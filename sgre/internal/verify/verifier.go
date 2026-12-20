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
	v.checkEvidence(ctx, c, &res)
	v.checkCounterevidence(ctx, c, &res)
	v.checkGuardDominance(ctx, c, file, fn, &res)
	v.checkNullReachability(ctx, c, file, fn, &res)
	v.checkBoundary(ctx, c, &res)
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
	src, err := v.functionSource(file, fn)
	if err != nil {
		res.Checks = append(res.Checks, Check{Kind: "variable_exists", Status: CheckUnknown,
			Reason: fmt.Sprintf("cannot read function source: %v", err)})
		return
	}
	if !identifierWord(src, name) {
		res.Checks = append(res.Checks, Check{Kind: "variable_exists", Status: CheckFail,
			Reason: fmt.Sprintf("variable %q does not appear in function %q", name, fn.Name)})
		return
	}
	res.Checks = append(res.Checks, Check{Kind: "variable_exists", Status: CheckPass,
		Reason: fmt.Sprintf("variable %q appears in function %q source", name, fn.Name)})
	if requiresPointer(c.VulnType) && !pointerLike(src, name) {
		res.Checks = append(res.Checks, Check{Kind: "variable_kind", Status: CheckUnknown,
			Reason: "pointer-ness not confirmed from source"})
		return
	}
	res.Checks = append(res.Checks, Check{Kind: "variable_kind", Status: CheckPass})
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

// checkEvidence verifies each supporting-evidence citation's provenance is a
// real, readable source location. It does not yet resolve a verdict_fact /
// graph ref back to the pipeline's computed fact — that mapping lands with AI
// claim production — but it confirms the cited file:line is not fabricated.
func (v *Verifier) checkEvidence(ctx context.Context, c *Claim, res *Result) {
	for i, ev := range c.Evidence {
		if strings.TrimSpace(ev.Provenance) == "" {
			continue
		}
		file, line, ok := splitProvenance(ev.Provenance)
		if !ok {
			res.Checks = append(res.Checks, Check{Kind: "evidence_provenance", Status: CheckUnsupported,
				Reason: fmt.Sprintf("evidence[%d] provenance %q is not a file:line", i, ev.Provenance)})
			continue
		}
		if report.SourceLineText(file, line, v.roots...) == "" {
			res.Checks = append(res.Checks, Check{Kind: "evidence_provenance", Status: CheckUnknown,
				Reason: fmt.Sprintf("evidence[%d] provenance %s:%d is unreadable", i, file, line)})
			continue
		}
		res.Checks = append(res.Checks, Check{Kind: "evidence_provenance", Status: CheckPass,
			Reason: fmt.Sprintf("evidence[%d] provenance %s:%d resolves", i, file, line)})
	}
}

// checkCounterevidence verifies each claimed counter-example is real: a cited
// guard line must exist, hold a null/guard check on the variable, and sit before
// the sink inside the same function. The outcome is stance-oriented: a fabricated
// guard overturns a defect_absent claim (its dismissal basis is false → REFUTED)
// but only degrades a defect_present claim to UNKNOWN (an ineffective cited
// counter-example does not refute the defect assertion itself — the claim's
// author must fix or drop the citation and resubmit).
func (v *Verifier) checkCounterevidence(ctx context.Context, c *Claim, res *Result) {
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
		if isNullGuard(line, variable) {
			res.Checks = append(res.Checks, Check{Kind: "counterevidence", Status: CheckPass,
				Reason: fmt.Sprintf("guard %s:%d is a real null check on %q before the sink", ce.File, ce.Line, variable)})
		} else {
			res.Checks = append(res.Checks, Check{Kind: "counterevidence", Status: invalidStatus,
				Reason: fmt.Sprintf("cited guard %s:%d is %q, not a null check on %q: %s", ce.File, ce.Line, line, variable, invalidNote)})
		}
	}
}

var arrayIndexRe = regexp.MustCompile(`\[([0-9]+)\]`)

// checkBoundary implements the buffer-overflow constant-index constraint: it
// re-reads the capacity declaration and the access index from source and
// compares them. A symbolic index degrades to UNKNOWN (range analysis is P1).
func (v *Verifier) checkBoundary(ctx context.Context, c *Claim, res *Result) {
	if c.VulnType != "buffer-overflow" {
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
	capLine := report.SourceLineText(c.CapacityRef.File, c.CapacityRef.Line, v.roots...)
	if capLine == "" {
		res.Checks = append(res.Checks, Check{Kind: "constraint", Status: CheckUnknown,
			Reason: fmt.Sprintf("cannot read capacity declaration %s:%d", c.CapacityRef.File, c.CapacityRef.Line)})
		return
	}
	cap, ok := arrayCapacity(capLine)
	if !ok {
		res.Checks = append(res.Checks, Check{Kind: "constraint", Status: CheckUnknown,
			Reason: fmt.Sprintf("capacity declaration %q has no literal [N] to compare against", capLine)})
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

// checkGuardDominance is the P1 control-flow constraint: for a claimed guard it
// builds the function's statement-level CFG (reusing graph.BuildStmtCFG) and
// checks whether the guard's condition actually DOMINATES the sink — i.e. every
// path to the sink passes through the guard. The outcome is stance-oriented:
//
//   - defect_present: a DOMINATING guard overturns the defect claim (REFUTED,
//     leaning false-positive); a non-dominating guard only invalidates that
//     cited counter-evidence (UNKNOWN — the defect assertion itself stands).
//   - defect_absent: a DOMINATING guard validates the dismissal (VERIFIED,
//     leaning false-positive); a non-dominating guard overturns the dismissal
//     (REFUTED, leaning true-positive).
//
// Dominance is a necessary, not sufficient, condition for protection: it proves
// the guard is on the path, not that its null-checked branch is the only safe one.
func (v *Verifier) checkGuardDominance(ctx context.Context, c *Claim, file *db.File, fn *db.Function, res *Result) {
	if len(c.Counter) == 0 {
		return
	}
	cfg, err := v.buildCFG(file, fn)
	if err != nil {
		res.Checks = append(res.Checks, Check{Kind: "guard_dominance", Status: CheckUnknown,
			Reason: fmt.Sprintf("cannot build CFG: %v", err)})
		return
	}
	// Resolve the sink with column awareness, not NodeAt(line): a for-cond
	// deref has no node of its own and NodeAt(line) would land on the init leaf
	// (the same shape a8da6a9 fixed for null_reachability). c.Target.Column is
	// used when present; when it is 0 derefStmtNode falls back to NodeAt(line).
	sink := derefStmtNode(cfg, eventLoc{line: c.Target.Line, column: c.Target.Column})
	if sink == nil {
		res.Checks = append(res.Checks, Check{Kind: "guard_dominance", Status: CheckUnknown,
			Reason: fmt.Sprintf("no CFG statement node contains sink line %d", c.Target.Line)})
		return
	}
	for i, ce := range c.Counter {
		if ce.Kind != "guard" {
			continue
		}
		guard := findControlNode(cfg, ce.Line)
		if guard == nil || ce.Line >= c.Target.Line {
			continue // the lexical check already reported a non-guard / late guard
		}
		if cfg.ReachesAvoiding(cfg.Entry, map[int]bool{guard.ID: true}, sink.ID) {
			if c.Stance == StanceDefectAbsent {
				res.Checks = append(res.Checks, Check{Kind: "guard_dominance", Status: CheckFail,
					Reason: fmt.Sprintf("guard[%d] %s:%d does not dominate the sink: a path reaches line %d without passing through it, so the dismissal is overturned", i, ce.File, ce.Line, c.Target.Line)})
			} else {
				res.Checks = append(res.Checks, Check{Kind: "guard_dominance", Status: CheckUnknown,
					Reason: fmt.Sprintf("guard[%d] %s:%d does not dominate the sink (a path reaches line %d without it), so this cited counter-evidence does not protect the dereference", i, ce.File, ce.Line, c.Target.Line)})
			}
		} else {
			if c.Stance == StanceDefectAbsent {
				res.Checks = append(res.Checks, Check{Kind: "guard_dominance", Status: CheckPass,
					Reason: fmt.Sprintf("guard[%d] %s:%d dominates the sink (every path passes through it): the dismissal basis holds", i, ce.File, ce.Line)})
			} else {
				res.Checks = append(res.Checks, Check{Kind: "guard_dominance", Status: CheckFail,
					Reason: fmt.Sprintf("guard[%d] %s:%d dominates the sink (every path passes through it): the claimed defect is protected against on every path", i, ce.File, ce.Line)})
			}
		}
	}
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
// Only when a null source or the deref cannot be resolved to a CFG node does
// the check fall back to the conservative source-order heuristic.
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
		if reassigns(n.Stmt.Text(), c.Target.Variable) {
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
	var reachedSrc eventLoc
	var viaCfg bool
	for i, s := range nulls {
		if srcNodes[i] == nil {
			// This source does not resolve to a CFG node (e.g. it sits in a
			// macro or declaration the CFG does not model). Fall back to the
			// source-order heuristic for it rather than dropping the source
			// (a dropped source could wrongly REFUTE the claim).
			if reachesBySourceOrder(s, derefLoc, killNodesLocs(cfg, c.Target.Variable)) {
				reached = true
				reachedSrc = s
				break
			}
			continue
		}
		if cfg.ReachesAvoiding(srcNodes[i].ID, killIDs, derefNode.ID) {
			reached = true
			reachedSrc = s
			viaCfg = true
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
		method := "source-order fallback"
		if viaCfg {
			method = "CFG path check"
		}
		if c.Stance == StanceDefectAbsent {
			res.Checks = append(res.Checks, Check{Kind: "null_reachability", Status: CheckFail,
				Reason: fmt.Sprintf("a NULL source at line %d reaches the dereference at line %d (%s), so the dismissal is overturned — the defect path is live", reachedSrc.line, c.Target.Line, method)})
			return
		}
		res.Checks = append(res.Checks, Check{Kind: "null_reachability", Status: CheckPass,
			Reason: fmt.Sprintf("NULL source at line %d reaches the dereference at line %d (%s: no kill intervenes on that path)", reachedSrc.line, c.Target.Line, method)})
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

// killNodesLocs returns the source positions of the statement nodes that
// reassign a non-null value to the variable (the kill set, as locations).
// Control headers are excluded for the same reason as in the path-sensitive
// kill set: their text spans the whole block.
func killNodesLocs(cfg *graph.StmtCFG, variable string) []eventLoc {
	var kills []eventLoc
	for _, n := range cfg.Nodes {
		if n.Kind != "stmt" || n.IsControl || n.Stmt.Text() == "" {
			continue
		}
		if reassigns(n.Stmt.Text(), variable) {
			kills = append(kills, eventLoc{line: n.StartLine, column: n.StartColumn})
		}
	}
	return kills
}

// reachesBySourceOrder is the legacy heuristic: a null source reaches the deref
// when no kill position sits strictly between them in source order. It
// over-refutes conditional kills (the kill in an if-branch is treated as
// certain) — kept only as the fallback for sources the CFG cannot localize.
func reachesBySourceOrder(s, derefLoc eventLoc, kills []eventLoc) bool {
	for _, k := range kills {
		if afterLoc(k, s) && !afterLoc(k, derefLoc) {
			return false
		}
	}
	return true
}

// afterLoc reports whether a is after b in source order (line, then column).
func afterLoc(a, b eventLoc) bool {
	return a.line > b.line || (a.line == b.line && a.column > b.column)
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

// reassigns reports whether a statement assigns a NON-null value to the variable
// (v = x, v += x, v++, ...) — the null-kill condition. It excludes the null
// source itself (v = NULL / 0 / nil / nullptr), the comparison v == x, and a
// pointer declaration / store through v (int *v = NULL, *v = x, v.member).
func reassigns(stmt, v string) bool {
	re := regexp.MustCompile(`\b` + regexp.QuoteMeta(v) + `\s*(\+\+|--|\+=|-=|\*=|/=|%=|<<=|>>=|&=|\|=|\^=|=)`)
	loc := re.FindStringIndex(stmt)
	if loc == nil {
		return false
	}
	if loc[0] > 0 {
		switch stmt[loc[0]-1] {
		case '*', '&', '.', '>':
			return false // pointer declaration / store-through / member
		}
	}
	op := re.FindStringSubmatch(stmt)[1]
	if op == "=" && loc[1] < len(stmt) && stmt[loc[1]] == '=' {
		return false // == comparison
	}
	if op == "=" {
		rhs := strings.TrimSpace(stmt[loc[1]:])
		if i := strings.IndexAny(rhs, ";,)"); i >= 0 {
			rhs = rhs[:i]
		}
		rhs = strings.TrimSpace(rhs)
		if rhs == "NULL" || rhs == "0" || rhs == "nil" || rhs == "nullptr" {
			return false // a null assignment is a source, not a kill
		}
	}
	return true
}

// buildCFG parses the function's source and builds its statement-level CFG,
// reusing the graph engine rather than re-deriving control flow.
func (v *Verifier) buildCFG(file *db.File, fn *db.Function) (*graph.StmtCFG, error) {
	src, err := readFile(file.Path, v.roots...)
	if err != nil {
		return nil, err
	}
	tree, err := parser.NewParser().ParseCached(src, file.Path)
	if err != nil {
		return nil, err
	}
	defer tree.Release()
	for _, def := range tree.RootNode().FindAll("function_definition") {
		if def.StartLine() != fn.StartLine {
			continue
		}
		body := def.FindFirst("compound_statement")
		if body == nil {
			continue
		}
		return graph.BuildStmtCFG(*body, def.EndLine()), nil
	}
	return nil, fmt.Errorf("function_definition not found at line %d", fn.StartLine)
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
	"constraint":        true, // buffer-overflow constant-index vs capacity
	"guard_dominance":   true, // CFG dominance of a cited guard
	"null_reachability": true, // CFG path-sensitive null-source reachability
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

// isNullGuard reports whether a source line looks like a null check on the
// variable: `if (p == NULL)`, `if (NULL == p)`, `if (p == 0)`, or `if (!p)`.
// This is a P0 lexical heuristic, not a dominance proof — it only confirms the
// cited line really holds a guard; checkCounterevidence separately requires the
// guard to sit before the sink. Full guard-dominance analysis is P1.
func isNullGuard(line, variable string) bool {
	line = strings.TrimSpace(line)
	if !strings.Contains(line, variable) {
		return false
	}
	return strings.Contains(line, "NULL") ||
		strings.Contains(line, "== 0") ||
		strings.Contains(line, "==0") ||
		strings.Contains(line, "!"+variable)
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

// functionSource returns the raw source text of the function's span (clamped to
// the file). It is the authoritative source for a function-local variable, which
// the indexer no longer persists.
func (v *Verifier) functionSource(file *db.File, fn *db.Function) (string, error) {
	data, err := readFile(file.Path, v.roots...)
	if err != nil {
		return "", err
	}
	lines := strings.Split(string(data), "\n")
	if fn.StartLine <= 0 || fn.EndLine < fn.StartLine || fn.EndLine > len(lines) {
		return "", fmt.Errorf("function span %d..%d outside file of %d lines", fn.StartLine, fn.EndLine, len(lines))
	}
	return strings.Join(lines[fn.StartLine-1:fn.EndLine], "\n"), nil
}

var identifierRe = regexp.MustCompile(`\b[A-Za-z_][A-Za-z0-9_]*\b`)

var simpleIdentifierRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// simpleIdentifier reports whether s is a single C identifier (a variable name),
// as opposed to a sink expression (`memcpy(...)`, `arr[i]`).
func simpleIdentifier(s string) bool {
	return simpleIdentifierRe.MatchString(s)
}

// identifierWord reports whether name appears as a whole C identifier in src.
func identifierWord(src, name string) bool {
	for _, m := range identifierRe.FindAllString(src, -1) {
		if m == name {
			return true
		}
	}
	return false
}

// pointerLike reports whether src uses name in a pointer form: a declaration
// (`int *name`, `int * name`), a dereference (`*name`), or a member access
// (`name->`). It is a lexical, best-effort pointer-ness signal.
func pointerLike(src, name string) bool {
	return strings.Contains(src, "*"+name) || strings.Contains(src, name+"->")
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

func arrayCapacity(line string) (int64, bool) {
	m := arrayIndexRe.FindStringSubmatch(line)
	if len(m) != 2 {
		return 0, false
	}
	return constantInt(m[1])
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
