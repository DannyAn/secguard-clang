package verify

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/DannyAn/secguard-clang/internal/db"
	"github.com/DannyAn/secguard-clang/internal/graph"
	"github.com/DannyAn/secguard-clang/internal/parser"
	"github.com/DannyAn/secguard-clang/internal/planner"
	"github.com/DannyAn/secguard-clang/internal/report"
)

// State is one verification verdict (issue §6.1), kept orthogonal to the
// existing findings.validation_status so the two models never collide.
type State string

const (
	StateVerified    State = "VERIFIED"
	StateRefuted     State = "REFUTED"
	StateUnknown     State = "UNKNOWN"
	StateUnsupported State = "UNSUPPORTED"
	StateError       State = "ERROR"
)

// Strength records the strongest check class a result actually exercised
// (issue §6.2). It is a capability label, not a calibrated probability.
type Strength string

const (
	StrengthFactChecked       Strength = "FACT_CHECKED"
	StrengthConstraintChecked Strength = "CONSTRAINT_CHECKED"
)

// FindingDirection is the verdict's reading direction for the underlying
// finding, derived from State x Stance. It exists so a downstream tally never
// has to guess what REFUTED means: a refuted defect_present claim leans
// false-positive, a refuted defect_absent claim leans true-positive.
type FindingDirection string

const (
	DirectionSupportsFinding FindingDirection = "supports_finding"
	DirectionAgainstFinding  FindingDirection = "against_finding"
	DirectionInconclusive    FindingDirection = "inconclusive"
)

// CheckStatus is one atomic check's outcome.
type CheckStatus string

const (
	CheckPass        CheckStatus = "pass"
	CheckFail        CheckStatus = "fail"
	CheckUnknown     CheckStatus = "unknown"
	CheckUnsupported CheckStatus = "unsupported"
)

// Check is one named, deterministic verification step with its reason, so the
// result is auditable down to which fact was checked and what was found.
type Check struct {
	Kind   string      `json:"kind"`
	Status CheckStatus `json:"status"`
	Reason string      `json:"reason,omitempty"`
}

// Result is the verifier's deterministic output for one claim.
type Result struct {
	ClaimID  string   `json:"claim_id"`
	State    State    `json:"state"`
	Strength Strength `json:"strength"`
	// Stance is the claim's position (echoed from the claim; default
	// defect_present), so the reader interprets State in the right direction.
	Stance string `json:"stance,omitempty"`
	// FindingDirection is the State x Stance reading for the underlying
	// finding: supports_finding / against_finding / inconclusive. A tally must
	// read this field, never State alone.
	FindingDirection FindingDirection `json:"finding_direction"`
	Checks           []Check          `json:"checks"`
	// Stale reports that the source snapshot no longer matches the index; the
	// facts on disk have drifted and the claim must not be applied.
	Stale bool `json:"stale,omitempty"`
}

// Verifier checks claims against authoritative SGRE facts. It is deterministic
// and never consults an LLM: every fact is re-derived from the database or the
// source file, never accepted from the claim's own assertions.
type Verifier struct {
	store db.Store
	// roots are the base directories used to resolve a claim's (possibly
	// relative) file path back to a real file on disk.
	roots []string
}

// New returns a verifier over the given store, resolving source paths relative
// to the provided roots (typically the scan's project root / cwd).
func New(store db.Store, roots ...string) *Verifier {
	return &Verifier{store: store, roots: roots}
}

// Verify runs every applicable check on the claim and returns the aggregate
// result. Aggregate precedence (worst wins): ERROR > REFUTED > UNKNOWN >
// UNSUPPORTED > VERIFIED. A REFUTED result always means THE CLAIM'S STANCE was
// overturned (a necessary condition of the claim's position failed); the
// reading for the underlying finding comes from FindingDirection, never from
// State alone.
func (v *Verifier) Verify(ctx context.Context, c *Claim) Result {
	res := Result{ClaimID: c.ClaimID}
	if err := c.ValidateSchema(); err != nil {
		// A schema error is a transport failure, not a refutation of the
		// claim's position: it must stay ERROR (inconclusive) rather than be
		// folded by finish's fail→REFUTED rule.
		res.State = StateError
		res.Strength = StrengthFactChecked
		res.Stance = c.Stance
		res.FindingDirection = DirectionInconclusive
		res.Checks = append(res.Checks, Check{Kind: "schema", Status: CheckFail, Reason: err.Error()})
		return res
	}
	if c.Stance == "" {
		c.Stance = StanceDefectPresent
	}
	res.Stance = c.Stance
	res.Checks = append(res.Checks, Check{Kind: "schema", Status: CheckPass})

	file := v.checkFile(ctx, c, &res)
	if file == nil {
		return v.finish(res)
	}
	// Once the file is resolved and confirmed current, everything downstream
	// operates on the indexed facts for that file.
	fn := v.checkFunction(ctx, c, file, &res)
	if fn == nil {
		return v.finish(res)
	}
	v.checkVariable(ctx, c, file, fn, &res)
	v.checkLine(ctx, c, file, fn, &res)
	v.checkStatement(ctx, c, &res)
	v.checkSeedEvent(ctx, c, file, &res)
	v.checkEvidence(ctx, c, &res)
	v.checkProgramEntities(ctx, c, file, fn, &res)
	v.checkCounterevidence(ctx, c, file, fn, &res)
	v.checkNullReachability(ctx, c, file, fn, &res)
	v.checkLifetimeReachability(ctx, c, file, fn, &res)
	v.checkDeadlockCycle(ctx, c, file, fn, &res)
	v.checkFormatString(ctx, c, file, fn, &res)
	v.checkHardcodedSecret(ctx, c, file, fn, &res)
	v.checkStackAddressEscape(ctx, c, file, fn, &res)
	v.checkInvalidFree(ctx, c, file, fn, &res)
	v.checkPathTraversal(ctx, c, file, fn, &res)
	v.checkRaceSharedAccess(ctx, c, file, fn, &res)
	v.checkEventExpression(ctx, c, file, fn, &res)
	v.checkLeakPath(ctx, c, file, fn, &res)
	v.checkUninitUse(ctx, c, file, fn, &res)
	v.checkBoundary(ctx, c, &res)
	v.checkDivideByZero(ctx, c, file, fn, &res)
	v.checkDismissalBasis(c, &res)
	return v.finish(res)
}

// checkFile verifies the target file exists in the index and that the source on
// disk still matches the index's checksum (the source-snapshot obligation). It
// returns the indexed *db.File, or nil when a later check cannot proceed.
func (v *Verifier) checkFile(ctx context.Context, c *Claim, res *Result) *db.File {
	file, err := v.store.GetFileByPath(ctx, c.Target.File)
	if err != nil || file == nil {
		res.Checks = append(res.Checks, Check{Kind: "file_exists", Status: CheckFail,
			Reason: fmt.Sprintf("file %q is not indexed (fabricated or misspelled path): %v", c.Target.File, err)})
		return nil
	}
	res.Checks = append(res.Checks, Check{Kind: "file_exists", Status: CheckPass})

	// Recompute the on-disk hash and compare to the index; a drift means every
	// indexed fact for this file is stale. The index stores absolute paths, so
	// read file.Path directly (falling back to the provided roots).
	data, err := readFile(file.Path, v.roots...)
	if err != nil {
		res.Checks = append(res.Checks, Check{Kind: "source_snapshot", Status: CheckUnknown,
			Reason: fmt.Sprintf("cannot read source to confirm snapshot: %v", err)})
		return nil
	}
	if cur := sha256Hex(data); cur != file.Checksum {
		res.Checks = append(res.Checks, Check{Kind: "source_snapshot", Status: CheckUnknown,
			Reason: fmt.Sprintf("file changed since indexing (indexed sha256 %s != current %s); re-run scan", file.Checksum, cur)})
		res.Stale = true
		return nil
	}
	res.Checks = append(res.Checks, Check{Kind: "source_snapshot", Status: CheckPass})
	return file
}

// checkFunction verifies the target function exists in the file. It returns the
// matched *db.Function, or nil when a later check cannot proceed.
func (v *Verifier) checkFunction(ctx context.Context, c *Claim, file *db.File, res *Result) *db.Function {
	funcs, err := v.store.ListFunctionsByFile(ctx, file.ID)
	if err != nil {
		res.Checks = append(res.Checks, Check{Kind: "function_exists", Status: CheckUnknown,
			Reason: fmt.Sprintf("list functions: %v", err)})
		return nil
	}
	for _, fn := range funcs {
		if fn.Name == c.Target.Function {
			res.Checks = append(res.Checks, Check{Kind: "function_exists", Status: CheckPass})
			return fn
		}
	}
	res.Checks = append(res.Checks, Check{Kind: "function_exists", Status: CheckFail,
		Reason: fmt.Sprintf("function %q not found in %q (indexed: %s)", c.Target.Function, file.Path, functionNames(funcs))})
	return nil
}

// checkVariable verifies the target variable exists. The indexer persists
// file-scope (global) variables in file_scope_variables, but it no longer
// persists function-local variables (the variables/expressions tables are
// legacy and empty), so a function-local variable is checked against the
// function's real source: the name must appear, and for a pointer-requiring
// type a `*name` or `name->` form must be present (best-effort — a deref sink
// already implies pointer-ness).
func (v *Verifier) checkVariable(ctx context.Context, c *Claim, file *db.File, fn *db.Function, res *Result) {
	if !variableCentricType(c.VulnType) {
		return
	}
	name := c.Target.Variable
	// Some types set Variable to the SINK EXPRESSION (a buffer-overflow call like
	// `memcpy(block, buffer, 64)` or an array access `digest[40]`) rather than a
	// simple name. For those the statement_match check already verifies the sink;
	// only a simple identifier is checked as a variable here.
	if !simpleIdentifier(name) {
		return
	}
	if gvars, err := v.store.ListFileScopeVariables(ctx); err == nil {
		for _, gv := range gvars {
			if gv.Name != name {
				continue
			}
			res.Checks = append(res.Checks, Check{Kind: "variable_exists", Status: CheckPass, Reason: "file-scope variable"})
			if requiresPointer(c.VulnType) && !gv.IsPointer {
				res.Checks = append(res.Checks, Check{Kind: "variable_kind", Status: CheckFail,
					Reason: fmt.Sprintf("%s requires a pointer, but file-scope %q is not a pointer", c.VulnType, name)})
			} else {
				res.Checks = append(res.Checks, Check{Kind: "variable_kind", Status: CheckPass})
			}
			return
		}
	}
	// Resolve a structured parameter/local declaration from the parser AST. The
	// old lexical pointer heuristic could not distinguish a pointer use from a
	// declaration and is intentionally gone.
	declFound, declPointer, declErr := v.functionVariableType(file, fn, name)
	if declErr == nil && declFound {
		res.Checks = append(res.Checks, Check{Kind: "variable_exists", Status: CheckPass,
			Reason: fmt.Sprintf("variable %q has a parameter/local declaration in function %q", name, fn.Name)})
		if requiresPointer(c.VulnType) && !declPointer {
			res.Checks = append(res.Checks, Check{Kind: "variable_kind", Status: CheckFail,
				Reason: fmt.Sprintf("%s requires a pointer, but %q is declared as a non-pointer", c.VulnType, name)})
			return
		}
		res.Checks = append(res.Checks, Check{Kind: "variable_kind", Status: CheckPass,
			Reason: "declaration pointer-ness confirmed from AST"})
		return
	}
	if declErr != nil {
		res.Checks = append(res.Checks, Check{Kind: "variable_exists", Status: CheckUnknown,
			Reason: fmt.Sprintf("cannot parse function to resolve variable %q: %v", name, declErr)})
		return
	}
	res.Checks = append(res.Checks, Check{Kind: "variable_exists", Status: CheckFail,
		Reason: fmt.Sprintf("no parameter/local/file-scope declaration resolves variable %q in function %q", name, fn.Name)})
}

// checkLine verifies the target line is inside the file and inside the function.
func (v *Verifier) checkLine(ctx context.Context, c *Claim, file *db.File, fn *db.Function, res *Result) {
	if c.Target.Line > file.LOC {
		res.Checks = append(res.Checks, Check{Kind: "line_in_range", Status: CheckFail,
			Reason: fmt.Sprintf("line %d is past the file's %d lines", c.Target.Line, file.LOC)})
		return
	}
	if fn.StartLine > 0 && (c.Target.Line < fn.StartLine || c.Target.Line > fn.EndLine) {
		res.Checks = append(res.Checks, Check{Kind: "line_in_range", Status: CheckFail,
			Reason: fmt.Sprintf("line %d is outside function %q (%d..%d)", c.Target.Line, fn.Name, fn.StartLine, fn.EndLine)})
		return
	}
	res.Checks = append(res.Checks, Check{Kind: "line_in_range", Status: CheckPass})
}

// checkStatement verifies the claimed source statement is present on the target
// line. This is the check that rejects a hallucinated or mislocated statement:
// the verifier re-reads the real source, it does not trust target.statement.
func (v *Verifier) checkStatement(ctx context.Context, c *Claim, res *Result) {
	if strings.TrimSpace(c.Target.Statement) == "" {
		res.Checks = append(res.Checks, Check{Kind: "statement_match", Status: CheckUnknown,
			Reason: "claim does not carry target.statement; cannot confirm the sink statement"})
		return
	}
	line := report.SourceLineText(c.Target.File, c.Target.Line, v.roots...)
	if line == "" {
		res.Checks = append(res.Checks, Check{Kind: "statement_match", Status: CheckUnknown,
			Reason: fmt.Sprintf("cannot read source line %d", c.Target.Line)})
		return
	}
	if strings.Contains(line, strings.TrimSpace(c.Target.Statement)) {
		res.Checks = append(res.Checks, Check{Kind: "statement_match", Status: CheckPass,
			Reason: fmt.Sprintf("source line %d contains the claimed statement", c.Target.Line)})
		return
	}
	res.Checks = append(res.Checks, Check{Kind: "statement_match", Status: CheckFail,
		Reason: fmt.Sprintf("source line %d is %q, which does not contain the claimed statement %q", c.Target.Line, line, c.Target.Statement)})
}

// checkCounterevidence verifies each claimed counter-example is real and that
// its guard protects the sink. It uses the parser/CFG, not a source-line text
// heuristic: the cited control condition must establish the variable non-null
// on exactly the branch that reaches the sink, and the guard must dominate the
// sink. A real null guard that does not protect the sink only invalidates that
// cited counter-evidence for a defect_present claim; it overturns a defect_absent
// claim. A fabricated guard overturns a defect_absent claim outright.
func (v *Verifier) checkCounterevidence(ctx context.Context, c *Claim, file *db.File, fn *db.Function, res *Result) {
	if len(c.Counter) == 0 {
		return
	}
	var cfg *graph.StmtCFG
	var cfgErr error
	cfgBuilt := false
	for i, ce := range c.Counter {
		if ce.Kind != "guard" {
			res.Checks = append(res.Checks, Check{Kind: "counterevidence", Status: CheckUnsupported,
				Reason: fmt.Sprintf("counterevidence[%d] kind %q is not checkable yet", i, ce.Kind)})
			continue
		}
		invalidStatus := CheckUnknown
		invalidNote := "the cited counter-evidence is invalid; fix or drop it and resubmit the claim"
		if c.Stance == StanceDefectAbsent {
			invalidStatus = CheckFail
			invalidNote = "the dismissal basis is fabricated, so the defect_absent claim is overturned"
		}
		if ce.Line <= 0 || strings.TrimSpace(ce.File) == "" {
			res.Checks = append(res.Checks, Check{Kind: "counterevidence", Status: invalidStatus,
				Reason: fmt.Sprintf("counterevidence[%d] guard has no file/line: %s", i, invalidNote)})
			continue
		}
		line := report.SourceLineText(ce.File, ce.Line, v.roots...)
		if line == "" {
			res.Checks = append(res.Checks, Check{Kind: "counterevidence", Status: CheckUnknown,
				Reason: fmt.Sprintf("cannot read cited guard line %s:%d", ce.File, ce.Line)})
			continue
		}
		variable := ce.Variable
		if variable == "" {
			variable = c.Target.Variable
		}
		if ce.Line >= c.Target.Line {
			res.Checks = append(res.Checks, Check{Kind: "counterevidence", Status: invalidStatus,
				Reason: fmt.Sprintf("cited guard %s:%d is at/after the sink line %d and cannot dominate it: %s", ce.File, ce.Line, c.Target.Line, invalidNote)})
			continue
		}
		if !cfgBuilt {
			cfg, cfgErr = v.buildCFG(file, fn)
			cfgBuilt = true
		}
		if cfgErr != nil {
			res.Checks = append(res.Checks, Check{Kind: "counterevidence", Status: CheckUnknown,
				Reason: fmt.Sprintf("cannot build CFG to validate guard %s:%d: %v", ce.File, ce.Line, cfgErr)})
			continue
		}
		guard := findControlNode(cfg, ce.Line)
		if guard == nil {
			res.Checks = append(res.Checks, Check{Kind: "counterevidence", Status: invalidStatus,
				Reason: fmt.Sprintf("cited guard %s:%d is not a control-flow condition: %s", ce.File, ce.Line, invalidNote)})
			continue
		}
		cond := controlCondition(guard.Stmt)
		safeTrue := containsString(parser.GuardedNonnullVars(cond), variable)
		safeFalse := containsString(parser.NullCheckedVars(cond), variable)
		if safeTrue == safeFalse {
			res.Checks = append(res.Checks, Check{Kind: "counterevidence", Status: invalidStatus,
				Reason: fmt.Sprintf("cited guard %s:%d is not a null check on %q: %s", ce.File, ce.Line, variable, invalidNote)})
			continue
		}
		res.Checks = append(res.Checks, Check{Kind: "counterevidence", Status: CheckPass,
			Reason: fmt.Sprintf("guard %s:%d is a real null check on %q, parsed from the AST", ce.File, ce.Line, variable)})
		sink := derefStmtNode(cfg, eventLoc{line: c.Target.Line, column: c.Target.Column})
		if sink == nil {
			res.Checks = append(res.Checks, Check{Kind: "guard_dominance", Status: CheckUnknown,
				Reason: fmt.Sprintf("no CFG statement node contains sink line %d", c.Target.Line)})
			continue
		}
		protective, reason := guardBranchProtects(cfg, guard, sink, cond, variable)
		if !protective {
			if c.Stance == StanceDefectAbsent {
				res.Checks = append(res.Checks, Check{Kind: "guard_dominance", Status: CheckFail,
					Reason: fmt.Sprintf("guard[%d] %s:%d does not protect the sink: %s, so the dismissal is overturned", i, ce.File, ce.Line, reason)})
			} else {
				res.Checks = append(res.Checks, Check{Kind: "guard_dominance", Status: CheckUnknown,
					Reason: fmt.Sprintf("guard[%d] %s:%d does not protect the sink: %s, so this cited counter-evidence does not refute the defect", i, ce.File, ce.Line, reason)})
			}
			continue
		}
		if c.Stance == StanceDefectAbsent {
			res.Checks = append(res.Checks, Check{Kind: "guard_dominance", Status: CheckPass,
				Reason: fmt.Sprintf("guard[%d] %s:%d dominates and protects the sink: the dismissal basis holds", i, ce.File, ce.Line)})
		} else {
			res.Checks = append(res.Checks, Check{Kind: "guard_dominance", Status: CheckFail,
				Reason: fmt.Sprintf("guard[%d] %s:%d dominates and protects the sink (the null-safe branch is the only one reaching it): the claimed defect is protected against", i, ce.File, ce.Line)})
		}
	}
}

// arrayCapacityForTarget resolves the array capacity from the parsed declaration
// at CapacityRef, for the actual target variable. The old regex picked the
// first [N] on the line and could attribute the wrong capacity to
// `int a[4], b[8]`.
func (v *Verifier) arrayCapacityForTarget(ctx context.Context, c *Claim, capRef *Target) (int64, bool) {
	if capRef == nil || strings.TrimSpace(capRef.File) == "" {
		return 0, false
	}
	variable := strings.TrimSpace(capRef.Variable)
	if variable == "" {
		variable = c.Target.Variable
	}
	if variable == "" {
		return 0, false
	}
	tree, err := v.parseSourceFile(capRef.File)
	if err != nil {
		return 0, false
	}
	defer tree.Release()
	root := tree.RootNode()
	macros := parser.CollectMacroValues(root)
	for _, decl := range root.FindAll("declaration") {
		if capRef.Line > 0 && decl.StartLine() != capRef.Line {
			continue
		}
		for _, child := range decl.NamedChildren() {
			if isDeclarationTypeKind(child.Kind()) {
				continue
			}
			if n, ok := findArrayDeclarator(child, variable); ok {
				size := n.ChildByFieldName("size")
				if size == nil {
					continue
				}
				if val, ok := constantInt(size.Text()); ok {
					return val, true
				}
				if val, ok := macros[strings.TrimSpace(size.Text())]; ok {
					return int64(val), true
				}
			}
		}
	}
	return 0, false
}

func findArrayDeclarator(n parser.Node, variable string) (parser.Node, bool) {
	if n.Kind() == "array_declarator" {
		if found, _ := declaratorNameAndPointer(n, variable, false); found {
			return n, true
		}
	}
	switch n.Kind() {
	case "init_declarator":
		if d := n.ChildByFieldName("declarator"); d != nil {
			return findArrayDeclarator(*d, variable)
		}
	case "pointer_declarator", "parenthesized_declarator", "array_declarator":
		for _, child := range n.NamedChildren() {
			if found, ok := findArrayDeclarator(child, variable); ok {
				return found, true
			}
		}
	}
	return parser.Node{}, false
}

// checkBoundary implements the buffer-overflow/out-of-bounds constant-index
// constraint: it re-reads the capacity declaration and the access index from
// source and compares them. A symbolic index degrades to UNKNOWN (range
// analysis is P1).
func (v *Verifier) checkBoundary(ctx context.Context, c *Claim, res *Result) {
	if c.VulnType != "buffer-overflow" && c.VulnType != "out-of-bounds" {
		return
	}
	if c.CapacityRef == nil || c.IndexExpr == "" {
		// No constraint was submitted (an auto-generated fact-only claim); the
		// fact checks above are the whole verification. Skip rather than degrade.
		return
	}
	idx, ok := constantInt(c.IndexExpr)
	if !ok {
		res.Checks = append(res.Checks, Check{Kind: "constraint", Status: CheckUnknown,
			Reason: fmt.Sprintf("index %q is symbolic; constant-vs-capacity comparison needs range analysis (P1)", c.IndexExpr)})
		return
	}
	cap, ok := v.arrayCapacityForTarget(ctx, c, c.CapacityRef)
	if !ok {
		res.Checks = append(res.Checks, Check{Kind: "constraint", Status: CheckUnknown,
			Reason: fmt.Sprintf("capacity declaration %s:%d has no resolved [N] for target %q", c.CapacityRef.File, c.CapacityRef.Line, c.Target.Variable)})
		return
	}
	// `idx >= cap` is the DEFECT-HOLDS signal (a boundary violation is proven).
	// Orient the status to the claim's stance, exactly as null_reachability does.
	if idx >= cap {
		if c.Stance == StanceDefectAbsent {
			res.Checks = append(res.Checks, Check{Kind: "constraint", Status: CheckFail,
				Reason: fmt.Sprintf("constant index %d >= capacity %d (boundary violation proven), so the dismissal is overturned", idx, cap)})
			return
		}
		res.Checks = append(res.Checks, Check{Kind: "constraint", Status: CheckPass,
			Reason: fmt.Sprintf("constant index %d >= capacity %d (boundary violation proven)", idx, cap)})
		return
	}
	if c.Stance == StanceDefectAbsent {
		res.Checks = append(res.Checks, Check{Kind: "constraint", Status: CheckPass,
			Reason: fmt.Sprintf("constant index %d < capacity %d (no boundary violation), so the dismissal is supported", idx, cap)})
		return
	}
	res.Checks = append(res.Checks, Check{Kind: "constraint", Status: CheckFail,
		Reason: fmt.Sprintf("constant index %d < capacity %d (no boundary violation)", idx, cap)})
}

// checkDivideByZero verifies a divide-by-zero finding with the pipeline's
// existing cross-assignment range engine (planner.RangeAt), not by re-reading a
// text hint. It only settles when the divisor's interval is known:
//   - exactly-zero interval -> defect present;
//   - a non-zero interval -> defect absent;
//   - an interval containing zero (but not exactly zero) -> UNKNOWN.
//
// The target line must contain a `/` or `%` whose divisor mentions the claimed
// variable; otherwise the check cannot bind the interval to the claim.
func (v *Verifier) checkDivideByZero(ctx context.Context, c *Claim, file *db.File, fn *db.Function, res *Result) {
	if c.VulnType != "divide-by-zero" || !simpleIdentifier(c.Target.Variable) {
		return
	}
	tree, def, err := v.parseFunction(file, fn)
	if err != nil {
		res.Checks = append(res.Checks, Check{Kind: "divide_by_zero", Status: CheckUnknown,
			Reason: fmt.Sprintf("cannot parse function for divide constraint: %v", err)})
		return
	}
	defer tree.Release()
	body := def.ChildByFieldName("body")
	if body == nil {
		res.Checks = append(res.Checks, Check{Kind: "divide_by_zero", Status: CheckUnknown,
			Reason: "function has no body"})
		return
	}
	if !divisionUsesVariable(*body, c.Target.Line, c.Target.Variable) {
		res.Checks = append(res.Checks, Check{Kind: "divide_by_zero", Status: CheckUnknown,
			Reason: fmt.Sprintf("target line %d has no `/` or `%%` with divisor %q", c.Target.Line, c.Target.Variable)})
		return
	}
	snap := planner.RangeAt(fn, *body, c.Target.Variable, c.Target.Line)
	if !snap.Known {
		res.Checks = append(res.Checks, Check{Kind: "divide_by_zero", Status: CheckUnknown,
			Reason: fmt.Sprintf("range analysis has no bounded interval for divisor %q at line %d", c.Target.Variable, c.Target.Line)})
		return
	}
	switch {
	case snap.DefinitelyZero:
		if c.Stance == StanceDefectAbsent {
			res.Checks = append(res.Checks, Check{Kind: "divide_by_zero", Status: CheckFail,
				Reason: fmt.Sprintf("divisor %q has interval %s (exactly zero), so the dismissal is overturned", c.Target.Variable, snap.Interval)})
			return
		}
		res.Checks = append(res.Checks, Check{Kind: "divide_by_zero", Status: CheckPass,
			Reason: fmt.Sprintf("divisor %q has interval %s (exactly zero): divide-by-zero proven", c.Target.Variable, snap.Interval)})
	case snap.NonZero:
		if c.Stance == StanceDefectAbsent {
			res.Checks = append(res.Checks, Check{Kind: "divide_by_zero", Status: CheckPass,
				Reason: fmt.Sprintf("divisor %q has non-zero interval %s, so the dismissal is supported", c.Target.Variable, snap.Interval)})
			return
		}
		res.Checks = append(res.Checks, Check{Kind: "divide_by_zero", Status: CheckFail,
			Reason: fmt.Sprintf("divisor %q has non-zero interval %s: divide-by-zero refuted", c.Target.Variable, snap.Interval)})
	default:
		res.Checks = append(res.Checks, Check{Kind: "divide_by_zero", Status: CheckUnknown,
			Reason: fmt.Sprintf("divisor %q interval %s contains zero but is not exactly zero; cannot settle", c.Target.Variable, snap.Interval)})
	}
}

func divisionUsesVariable(body parser.Node, line int, variable string) bool {
	for _, expr := range body.FindAll("binary_expression") {
		if expr.StartLine() != line {
			continue
		}
		op := parser.BinaryOperator(expr)
		if op != "/" && op != "%" {
			continue
		}
		children := expr.NamedChildren()
		if len(children) >= 2 && containsIdentifier(children[1], variable) {
			return true
		}
	}
	for _, assign := range body.FindAll("assignment_expression") {
		if assign.StartLine() != line {
			continue
		}
		op := parser.AssignmentOperator(assign)
		if op != "/=" && op != "%=" {
			continue
		}
		if _, rhs, ok := assign.AssignParts(); ok && containsIdentifier(rhs, variable) {
			return true
		}
	}
	return false
}

// checkNullReachability is the P1 dataflow constraint for null-deref: it reuses
// the persisted security_events (NULL_VALUE / NULL_GUARD / DEREFERENCE) and the
// statement CFG to check whether a NULL source actually REACHES the claimed
// dereference. A kill is a statement that reassigns a NON-null value to the
// variable; the check is PATH-SENSITIVE — a null source reaches the dereference
// when the CFG contains a path from the source to the deref that traverses NO
// kill node (cfg.ReachesAvoiding). A conditional kill inside an if-branch
// therefore does NOT mask a null source on the fall-through path (the
// source-order heuristic wrongly REFUTED `p = NULL; if (c) p = input; *p`).
// A null source that cannot be resolved to a CFG node degrades the check to
// UNKNOWN; there is no source-order fallback that could wrongly REFUTE a live
// path.
// A claim whose dereference has no reaching null source is refuted — this is
// what rejects an auto-confirmed false positive like
// `p = NULL; ...; for (p = input; *p; p++)`.
func (v *Verifier) checkNullReachability(ctx context.Context, c *Claim, file *db.File, fn *db.Function, res *Result) {
	if c.VulnType != "null-deref" || !simpleIdentifier(c.Target.Variable) {
		return
	}
	nulls, _, derefs, err := v.nullDerefEvents(ctx, file, fn, c.Target.Variable)
	if err != nil {
		res.Checks = append(res.Checks, Check{Kind: "null_reachability", Status: CheckUnknown,
			Reason: fmt.Sprintf("list null events: %v", err)})
		return
	}
	if len(nulls) == 0 {
		// No NULL_VALUE event: the null may be external/cross-function, which the
		// event-based check cannot resolve. The fact checks above still stand; the
		// dataflow check only runs when there is a null source to trace.
		return
	}
	cfg, err := v.buildCFG(file, fn)
	if err != nil {
		res.Checks = append(res.Checks, Check{Kind: "null_reachability", Status: CheckUnknown,
			Reason: fmt.Sprintf("cannot build CFG: %v", err)})
		return
	}

	// The deref position: the DEREFERENCE event at the target line carries the
	// exact column, which disambiguates same-line statements (a for-loop init vs
	// its condition).
	derefLoc := eventLoc{line: c.Target.Line}
	for _, d := range derefs {
		if d.line == c.Target.Line {
			derefLoc = eventLoc{line: d.line, column: d.column}
			break
		}
	}

	// Kill nodes: statement nodes that reassign a non-null value to the
	// variable. Control headers (if/while/for) are EXCLUDED: their Text()
	// spans the whole block, so a reassignment inside the block would be
	// misattributed to the header — and the header dominates every later
	// node, which would mask ALL paths. The block's statements have their own
	// leaf nodes, so no kill is lost. The deref node itself is removed from
	// the kill set so a node that both reassigns and dereferences (a
	// for-update `p = p->next`) can still be the reachability target.
	killIDs := map[int]bool{}
	for _, n := range cfg.Nodes {
		if n.Kind != "stmt" || n.IsControl || n.Stmt.Text() == "" {
			continue
		}
		if statementReassigns(n.Stmt, c.Target.Variable) {
			killIDs[n.ID] = true
		}
	}

	derefNode := derefStmtNode(cfg, derefLoc)
	srcNodes := make([]*graph.StmtNode, 0, len(nulls))
	for _, s := range nulls {
		srcNodes = append(srcNodes, cfg.NodeAtColumn(s.line, s.column))
	}
	if derefNode == nil {
		res.Checks = append(res.Checks, Check{Kind: "null_reachability", Status: CheckUnknown,
			Reason: fmt.Sprintf("no CFG statement node contains the dereference at line %d; path-sensitive check unavailable", c.Target.Line)})
		return
	}
	delete(killIDs, derefNode.ID)

	reached := false
	unresolved := false
	var reachedSrc eventLoc
	for i, s := range nulls {
		if srcNodes[i] == nil {
			// The CFG cannot localize this source (e.g. a macro/declaration).
			// Do not fall back to a source-order heuristic: an unverified kill
			// could wrongly REFUTE a live null path. If no resolved source
			// reaches the dereference, the check must degrade to UNKNOWN.
			unresolved = true
			continue
		}
		if cfg.ReachesAvoiding(srcNodes[i].ID, killIDs, derefNode.ID) {
			reached = true
			reachedSrc = s
			break
		}
	}
	// `reached` is the DEFECT-HOLDS signal: a NULL source reaches the deref.
	// The check status is oriented to the claim's stance — a defect_present
	// claim is SUPPORTED by "reached" and a defect_absent (dismissal) claim is
	// OVERTURNED by it; the converse holds when no source reaches. Orientation
	// is what keeps a dismissal claim from reading a live null path as
	// "supported" (issue #367 follow-up: only counterevidence/guard_dominance
	// were stance-oriented before; the positive null path was not).
	devHolds := reached

	if devHolds {
		if c.Stance == StanceDefectAbsent {
			res.Checks = append(res.Checks, Check{Kind: "null_reachability", Status: CheckFail,
				Reason: fmt.Sprintf("a NULL source at line %d reaches the dereference at line %d (CFG path check), so the dismissal is overturned — the defect path is live", reachedSrc.line, c.Target.Line)})
			return
		}
		res.Checks = append(res.Checks, Check{Kind: "null_reachability", Status: CheckPass,
			Reason: fmt.Sprintf("NULL source at line %d reaches the dereference at line %d (CFG path check: no kill intervenes on that path)", reachedSrc.line, c.Target.Line)})
		return
	}
	if unresolved {
		res.Checks = append(res.Checks, Check{Kind: "null_reachability", Status: CheckUnknown,
			Reason: fmt.Sprintf("at least one NULL source could not be resolved to a CFG node, so the path-sensitive check cannot prove that no source reaches the dereference at line %d", c.Target.Line)})
		return
	}
	if c.Stance == StanceDefectAbsent {
		res.Checks = append(res.Checks, Check{Kind: "null_reachability", Status: CheckPass,
			Reason: fmt.Sprintf("no NULL source reaches the dereference at line %d — every CFG path from each NULL source passes through a reassignment kill, so the dismissal is supported", c.Target.Line)})
		return
	}
	res.Checks = append(res.Checks, Check{Kind: "null_reachability", Status: CheckFail,
		Reason: fmt.Sprintf("no NULL source reaches the dereference at line %d — every CFG path from each NULL source to the dereference passes through a reassignment kill", c.Target.Line)})
}

// derefStmtNode resolves the CFG node owning the dereference. A for-loop
// header's init/cond/update are same-line zero-range leaf nodes while the COND
// clause has no node of its own — the header carries it. NodeAtColumn resolves
// a cond-column deref to the INIT leaf (smallest range wins, then latest start
// column); when the deref column lies beyond that leaf's own text span, the
// deref actually sits in a later clause (the cond), so the node falls back to
// the enclosing control header. Without this, `p = NULL; for (p = input; *p;
// p++)` resolved the deref to the init-kill and then removed it from the kill
// set, letting the null source "reach" — the exact cJSON production
// false-positive shape the check exists to reject.
func derefStmtNode(cfg *graph.StmtCFG, deref eventLoc) *graph.StmtNode {
	n := cfg.NodeAtColumn(deref.line, deref.column)
	if n == nil || deref.column <= 0 || n.IsControl || n.Kind != "stmt" {
		return n
	}
	if n.EndLine != n.StartLine {
		return n // a multi-line leaf owns its whole span; the column is inside it
	}
	spanEnd := n.StartColumn + len(n.Stmt.Text())
	if deref.column <= spanEnd {
		return n // the deref column is within this leaf's own clause text
	}
	if header := findControlNode(cfg, deref.line); header != nil && header.ID != n.ID {
		return header
	}
	return n
}

// controlCondition returns the condition expression of a control header, or
// the zero Node when the header has no condition (for(;;), switch, ...).
func controlCondition(stmt parser.Node) parser.Node {
	switch stmt.Kind() {
	case "if_statement", "while_statement", "for_statement", "do_statement":
		if cond := stmt.ChildByFieldName("condition"); cond != nil {
			return *cond
		}
	}
	return parser.Node{}
}

// guardBranchProtects verifies that the cited null guard both dominates the
// sink and places the sink on the branch where the variable is non-null. The
// parser's structured guard analysis (GuardedNonnullVars / NullCheckedVars)
// supplies the branch polarity; cfg.Reaches/ReachesAvoiding supplies control
// flow. A guard that merely appears before the sink no longer counts.
func guardBranchProtects(cfg *graph.StmtCFG, guard, sink *graph.StmtNode, cond parser.Node, variable string) (bool, string) {
	safeTrue := containsString(parser.GuardedNonnullVars(cond), variable)
	safeFalse := containsString(parser.NullCheckedVars(cond), variable)
	if safeTrue == safeFalse {
		return false, "the condition is not a branch-specific null guard on the variable"
	}
	if cfg.ReachesAvoiding(cfg.Entry, map[int]bool{guard.ID: true}, sink.ID) {
		return false, "a path reaches the sink without passing through the guard"
	}
	safeSuccs, unsafeSuccs := guard.TrueSuccs, guard.FalseSuccs
	if safeFalse {
		safeSuccs, unsafeSuccs = guard.FalseSuccs, guard.TrueSuccs
	}
	if !anyReach(cfg, safeSuccs, sink.ID) {
		return false, "the null-safe branch does not reach the sink"
	}
	if anyReach(cfg, unsafeSuccs, sink.ID) {
		return false, "the null-unsafe branch also reaches the sink"
	}
	return true, ""
}

func anyReach(cfg *graph.StmtCFG, starts []int, target int) bool {
	for _, start := range starts {
		if cfg.Reaches(start, target) {
			return true
		}
	}
	return false
}

func containsIdentifier(n parser.Node, name string) bool {
	if n.Kind() == "" {
		return false
	}
	if n.Kind() == "identifier" && n.Text() == name {
		return true
	}
	for _, child := range n.NamedChildren() {
		if containsIdentifier(child, name) {
			return true
		}
	}
	return false
}

func containsString(items []string, want string) bool {
	for _, item := range items {
		if item == want {
			return true
		}
	}
	return false
}

// eventLoc is one security_event resolved to its source line/column for a
// variable.
type eventLoc struct {
	eventType string
	line      int
	column    int
}

// nullDerefEvents returns the NULL_VALUE / NULL_GUARD / DEREFERENCE events for a
// variable inside a function, resolved to source positions.
func (v *Verifier) nullDerefEvents(ctx context.Context, file *db.File, fn *db.Function, variable string) (nulls, guards, derefs []eventLoc, err error) {
	locs, err := v.store.ListLocationsByFile(ctx, file.ID)
	if err != nil {
		return nil, nil, nil, err
	}
	inFn := make(map[int64]*db.Location)
	for _, l := range locs {
		if l.Line >= fn.StartLine && l.Line <= fn.EndLine {
			inFn[l.ID] = l
		}
	}
	collect := func(eventType string) error {
		events, err := v.store.ListEventsByType(ctx, eventType)
		if err != nil {
			return err
		}
		for _, e := range events {
			loc, ok := inFn[e.LocationID]
			if !ok {
				continue
			}
			if eventVariable(e.Properties) != variable {
				continue
			}
			el := eventLoc{eventType: eventType, line: loc.Line, column: loc.Column}
			switch eventType {
			case "NULL_VALUE":
				nulls = append(nulls, el)
			case "NULL_GUARD":
				guards = append(guards, el)
			case "DEREFERENCE":
				derefs = append(derefs, el)
			}
		}
		return nil
	}
	if err := collect("NULL_VALUE"); err != nil {
		return nil, nil, nil, err
	}
	if err := collect("NULL_GUARD"); err != nil {
		return nil, nil, nil, err
	}
	if err := collect("DEREFERENCE"); err != nil {
		return nil, nil, nil, err
	}
	return nulls, guards, derefs, nil
}

// eventVariable extracts the variable name from a security_event's properties.
func eventVariable(properties string) string {
	var p struct {
		Variable string `json:"variable"`
	}
	if err := json.Unmarshal([]byte(properties), &p); err != nil {
		return ""
	}
	return p.Variable
}

// statementReassigns reports whether a CFG statement assigns a NON-null value
// to the variable (v = x, v += x, v++, ...) — the null-kill condition. It walks
// the parser AST instead of regexing the statement text, so comments/strings
// and store-through (`*p = x`, `p->f = x`) or comparisons cannot be mistaken
// for a kill. A `v = NULL/0/(void*)0` assignment is a null source, not a kill.
func statementReassigns(stmt parser.Node, variable string) bool {
	for _, assign := range stmt.FindAll("assignment_expression") {
		lhs, rhs, ok := assign.AssignParts()
		if !ok || lhs.Kind() != "identifier" || lhs.Text() != variable {
			continue
		}
		if parser.AssignmentOperator(assign) == "=" && parser.IsNullLiteral(rhs) {
			continue
		}
		return true
	}
	for _, update := range stmt.FindAll("update_expression") {
		for _, c := range update.NamedChildren() {
			if c.Kind() == "identifier" && c.Text() == variable {
				return true
			}
		}
	}
	return false
}

// parseFunction parses file and returns the function_definition at fn's start
// line. Callers own the returned tree and must Release it.
func (v *Verifier) parseFunction(file *db.File, fn *db.Function) (*parser.Tree, parser.Node, error) {
	src, err := readFile(file.Path, v.roots...)
	if err != nil {
		return nil, parser.Node{}, err
	}
	tree, err := parser.NewParser().ParseCached(src, file.Path)
	if err != nil {
		return nil, parser.Node{}, err
	}
	for _, def := range tree.RootNode().FindAll("function_definition") {
		if def.StartLine() == fn.StartLine {
			return tree, def, nil
		}
	}
	tree.Release()
	return nil, parser.Node{}, fmt.Errorf("function_definition not found at line %d", fn.StartLine)
}

// buildCFG parses the function's source and builds its statement-level CFG,
// reusing the graph engine rather than re-deriving control flow.
func (v *Verifier) buildCFG(file *db.File, fn *db.Function) (*graph.StmtCFG, error) {
	tree, def, err := v.parseFunction(file, fn)
	if err != nil {
		return nil, err
	}
	defer tree.Release()
	body := def.FindFirst("compound_statement")
	if body == nil {
		return nil, fmt.Errorf("function_definition has no compound body")
	}
	return graph.BuildStmtCFG(*body, def.EndLine()), nil
}

// findControlNode returns the condition header (if/while/for) at line, falling
// back to the header that spans the line. A guard is a condition header, not the
// leaf statement inside its branch.
func findControlNode(cfg *graph.StmtCFG, line int) *graph.StmtNode {
	for _, n := range cfg.Nodes {
		if n.IsControl && n.StartLine == line {
			return n
		}
	}
	for _, n := range cfg.Nodes {
		if n.IsControl && n.StartLine <= line && line <= n.EndLine {
			return n
		}
	}
	return nil
}

// constraintKinds are the check kinds that exercise a real program-constraint
// verification (issue §6.2 CONSTRAINT_CHECKED), as opposed to fact lookups.
var constraintKinds = map[string]bool{
	"constraint":               true, // buffer-overflow/out-of-bounds constant-index vs capacity
	"guard_dominance":          true, // CFG guard dominance + null-safe branch polarity
	"null_reachability":        true, // CFG path-sensitive null-source reachability
	"divide_by_zero":           true, // cross-assignment range interval for the divisor
	"lifetime_reachability":    true, // CFG free/use and free/free reachability
	"deadlock_cycle":           true, // persisted LOCK_ORDER cycle
	"format_string_arg":        true, // non-literal format argument at the target call
	"hardcoded_secret_literal": true, // claimed secret literal exists at target line
	"stack_escape_source":      true, // address of a caller-frame local escapes
	"invalid_free_call":        true, // deallocator argument resolves to the claimed non-heap base
	"path_traversal_arg":       true, // path argument / chmod mode witness
	"race_shared_access":       true, // GLOBAL_ACCESS supports a shared-data race
	"event_expression":         true, // event expression witness exists in the parser AST
	"leak_path":                true, // allocation/acquire reaches exit without a release
	"uninit_use":               true, // stack use path avoids initialization / parser use witness
}

// checkDismissalBasis guards against a VACUOUS dismissal: a defect_absent claim
// asserts the finding is NOT a defect, but that assertion is only machine-
// verifiable through a dismissal-supporting constraint — a dominating guard, an
// unreachable NULL source, or an in-bounds index (all surfaced as a passing
// constraint check under the defect_absent orientation of those checks). If no
// such check passed, the dismissal is UNSUPPORTED, never VERIFIED — otherwise an
// empty counterevidence list would silently export a false dismissal.
func (v *Verifier) checkDismissalBasis(c *Claim, res *Result) {
	if c.Stance != StanceDefectAbsent {
		return
	}
	for _, chk := range res.Checks {
		if constraintKinds[chk.Kind] && chk.Status == CheckPass {
			return
		}
	}
	res.Checks = append(res.Checks, Check{Kind: "dismissal_basis", Status: CheckUnsupported,
		Reason: "defect_absent claim carries no machine-checkable dismissal basis (no dominating guard, no unreachable NULL source, no in-bounds index); it cannot be verified as a dismissal"})
}

// finish folds the check list into the aggregate state, strength, and the
// stance-oriented finding direction.
func (v *Verifier) finish(res Result) Result {
	strength := StrengthFactChecked
	for _, c := range res.Checks {
		if constraintKinds[c.Kind] && c.Status == CheckPass {
			strength = StrengthConstraintChecked
		}
	}
	res.Strength = strength
	for _, c := range res.Checks {
		switch c.Status {
		case CheckFail:
			res.State = StateRefuted
			res.FindingDirection = directionFor(res.Stance, res.State)
			return res
		case CheckUnknown:
			res.State = StateUnknown
		case CheckUnsupported:
			if res.State != StateUnknown {
				res.State = StateUnsupported
			}
		}
	}
	if res.State == "" {
		res.State = StateVerified
	}
	res.FindingDirection = directionFor(res.Stance, res.State)
	return res
}

// directionFor maps State x Stance to the reading for the underlying finding.
// State alone is ambiguous: REFUTED means the CLAIM's position was overturned,
// so it leans false-positive for a defect_present claim and true-positive for a
// defect_absent claim.
func directionFor(stance string, state State) FindingDirection {
	switch state {
	case StateVerified:
		if stance == StanceDefectAbsent {
			return DirectionAgainstFinding
		}
		return DirectionSupportsFinding
	case StateRefuted:
		if stance == StanceDefectAbsent {
			return DirectionSupportsFinding
		}
		return DirectionAgainstFinding
	}
	return DirectionInconclusive
}

func requiresPointer(vulnType string) bool {
	switch vulnType {
	case "null-deref", "use-after-free", "double-free":
		return true
	}
	return false
}

func functionNames(funcs []*db.Function) string {
	names := make([]string, 0, len(funcs))
	for _, fn := range funcs {
		names = append(names, fn.Name)
	}
	if len(names) == 0 {
		return "none"
	}
	return strings.Join(names, ", ")
}

// readFile reads a file by absolute path, falling back to joining the path
// against each root for a claim that carried a relative spelling.
func readFile(path string, roots ...string) ([]byte, error) {
	if data, err := os.ReadFile(path); err == nil {
		return data, nil
	}
	for _, root := range roots {
		if root == "" {
			continue
		}
		if data, err := os.ReadFile(filepath.Join(root, path)); err == nil {
			return data, nil
		}
	}
	return nil, fmt.Errorf("no readable file at %q", path)
}

// functionVariableType resolves a parameter/local declaration of name from the
// parser AST. arrayIsPointer is true for a parameter (array parameters decay to
// pointers) and false for a local declaration (a local array is not a pointer).
func (v *Verifier) functionVariableType(file *db.File, fn *db.Function, name string) (found, pointer bool, err error) {
	tree, def, err := v.parseFunction(file, fn)
	if err != nil {
		return false, false, err
	}
	defer tree.Release()

	for _, fd := range def.FindAll("function_declarator") {
		params := fd.ChildByFieldName("parameters")
		if params == nil {
			continue
		}
		for _, p := range params.NamedChildren() {
			if p.Kind() != "parameter_declaration" {
				continue
			}
			pd := p.ChildByFieldName("declarator")
			if pd == nil {
				continue
			}
			if f, ptr := declaratorNameAndPointer(*pd, name, true); f {
				return true, ptr, nil
			}
		}
		break
	}
	body := def.ChildByFieldName("body")
	if body == nil {
		return false, false, nil
	}
	for _, decl := range body.FindAll("declaration") {
		for _, child := range decl.NamedChildren() {
			if isDeclarationTypeKind(child.Kind()) {
				continue
			}
			if f, ptr := declaratorNameAndPointer(child, name, false); f {
				return true, ptr, nil
			}
		}
	}
	return false, false, nil
}

func declaratorNameAndPointer(n parser.Node, name string, arrayIsPointer bool) (found, pointer bool) {
	switch n.Kind() {
	case "identifier", "field_identifier":
		return n.Text() == name, false
	case "pointer_declarator":
		for _, c := range n.NamedChildren() {
			if f, _ := declaratorNameAndPointer(c, name, arrayIsPointer); f {
				return true, true
			}
		}
	case "array_declarator":
		for _, c := range n.NamedChildren() {
			if f, ptr := declaratorNameAndPointer(c, name, arrayIsPointer); f {
				return true, ptr || arrayIsPointer
			}
		}
	case "init_declarator":
		if d := n.ChildByFieldName("declarator"); d != nil {
			return declaratorNameAndPointer(*d, name, arrayIsPointer)
		}
	case "function_declarator":
		if d := n.ChildByFieldName("declarator"); d != nil {
			return declaratorNameAndPointer(*d, name, arrayIsPointer)
		}
	case "parenthesized_declarator":
		for _, c := range n.NamedChildren() {
			if f, ptr := declaratorNameAndPointer(c, name, arrayIsPointer); f {
				return true, ptr
			}
		}
	}
	return false, false
}

func isDeclarationTypeKind(kind string) bool {
	switch kind {
	case "primitive_type", "sized_type_specifier", "type_identifier",
		"struct_specifier", "union_specifier", "enum_specifier",
		"storage_class_specifier", "type_qualifier", "attribute_specifier",
		"attribute_declaration", "comment":
		return true
	}
	return false
}

var simpleIdentifierRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// simpleIdentifier reports whether s is a single C identifier (a variable name),
// as opposed to a sink expression (`memcpy(...)`, `arr[i]`).
func simpleIdentifier(s string) bool {
	return simpleIdentifierRe.MatchString(s)
}

func constantInt(s string) (int64, bool) {
	n, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
	return n, err == nil
}

// splitProvenance parses a "file:line" provenance, splitting on the LAST colon
// so a Windows drive letter or a colon inside the path is not misread.
func splitProvenance(p string) (file string, line int, ok bool) {
	i := strings.LastIndex(p, ":")
	if i <= 0 || i == len(p)-1 {
		return "", 0, false
	}
	n, err := strconv.Atoi(p[i+1:])
	if err != nil || n <= 0 {
		return "", 0, false
	}
	return p[:i], n, true
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
