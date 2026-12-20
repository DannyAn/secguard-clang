package planner

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/DannyAn/secguard-clang/internal/symbols"
)

type EvidenceItem struct {
	Type              string `json:"type"`
	VulnerabilityType string `json:"vulnerability_type"`
	SuspicionLevel    string `json:"suspicion_level,omitempty"`
	// MayFree marks a double-free candidate whose first release is conditional
	// (a release helper that frees only on some paths). The candidate is a
	// possible double free; the report and the Hint say so explicitly.
	MayFree         bool               `json:"may_free,omitempty"`
	HasDefiniteNull bool               `json:"has_definite_null,omitempty"`
	MacroContext    bool               `json:"macro_context,omitempty"`
	MacroDefs       []symbols.MacroDef `json:"-"`
	Target          TargetInfo         `json:"target"`
	// APIName is the called function (the unchecked-return callee, the banned
	// dangerous-function name when it is not carried by the variable) so the
	// report layer can render a fix strategy that names the exact API instead
	// of a generic "check the callee's return" / "replace the banned call".
	APIName    string `json:"api_name,omitempty"`
	SourceLine int    `json:"source_line,omitempty"`
	// SourceLines collects every pipeline-proven decisive source line for the
	// candidate — the free-site of a use-after-free, the two frees of a
	// double-free, the declaration of an uninit read, the origin of a null or
	// taint value, the racing write, the unguarded dereference. The report
	// widens the Code Context window to cover the source→sink span so a
	// fragment's "free(p) at line N" is checkable in view, not just trusted.
	SourceLines []int `json:"source_lines,omitempty"`
	// Category carries the event's sub-class (e.g. command_injection,
	// argument_injection, crlf_injection) so report consumers can resolve the
	// per-category CWE via CWEForCategory(vulnType, category) when a single
	// vuln_type covers multiple CWEs.
	Category string `json:"category,omitempty"`
	// Array/Index/IndexSource/CapacitySymbol/Size carry the buffer-overflow /
	// out-of-bounds resolved access facts (the buffer, its index expression, the
	// struct field the index came from, the capacity macro spelling, and the
	// resolved element count). The cross-type dedup keys on them so a
	// write-flavored CWE-787 access and a read-flavored CWE-125 access of the
	// SAME element collapse into one finding without re-parsing evidence text.
	Array          string `json:"array,omitempty"`
	Index          string `json:"index,omitempty"`
	IndexSource    string `json:"index_source,omitempty"`
	CapacitySymbol string `json:"capacity_symbol,omitempty"`
	Size           int    `json:"size,omitempty"`
	// BaseKind is the stack-address-escape local's declared-type shape
	// ("pointer" / "array" / "struct" / "union" / "scalar" /
	// "typedef_pointer" / "opaque"): whether `&q->f` addresses this frame or
	// the pointee depends on it, so the AI can judge the opaque-typedef
	// downgrade from the index row (issue #263).
	BaseKind string `json:"base_kind,omitempty"`
	// CWEChain is the machine-readable root-cause chain when the candidate
	// carries one: the finding's own CWE (the fixable root cause) followed by
	// the consequence CWE, e.g. "CWE-125 → CWE-476" for an out-of-bounds access
	// whose element pointer member is dereferenced downstream. It is ONE
	// finding, deliberately: the missing bounds check is the defect, the
	// wild/null dereference is what it produces. The chain is exported here (and
	// as a SARIF property) so downstream consumers see the second CWE without a
	// duplicate finding.
	CWEChain string `json:"cwe_chain,omitempty"`
	// Hint is a compact, Go-precomputed verdict hint rendered in the candidate
	// index (_index.md) so the AI classifier can usually decide from the row
	// alone — opening the evidence file / source only when the hint is
	// insufficient. It carries the flow facts the pipeline already computed.
	Hint string `json:"hint,omitempty"`
	// HintTokens is the decomposed token sequence behind Hint (same order,
	// same content), so the report layer can render each token with its
	// registry description (the candidate file's "## Pipeline Tokens"
	// section) without re-parsing the joined hint. Empty = no tokens (Hint
	// is the "—" placeholder).
	HintTokens []string `json:"hint_tokens,omitempty"`
	// VerdictFacts are the type's decisive facts as short structured lines
	// (token + one sentence + provenance line numbers), rendered in the
	// candidate file's "## Verdict Facts" section. They are the distilled
	// semantic-graph answers the classifier needs — NOT raw CFG/DFG/call
	// dumps (those are pure noise to an LLM and blow the per-range context
	// budget). Empty = the type has not declared a facts contract yet
	// (Evidence Contract v2 rolls out per type; see
	// docs/evidence-contract-v2-design.md).
	VerdictFacts []VerdictFact `json:"verdict_facts,omitempty"`
	// NullOriginTier is the null-deref nullable-origin classification
	// ("cfg-proof" / "malloc-fail" / "caller-arg" / "external-unknown"),
	// carried so the report layer can embed the callee definition for the
	// malloc-fail call-result tier without re-deriving it.
	NullOriginTier string `json:"null_origin_tier,omitempty"`
	// ChainKind mirrors Candidate.ChainKind ("root" / "hop" / "") so the report
	// layer can tell a caller-arg candidate rooted at an UNGUARDED external
	// entry (no concrete NULL witness) from a forwarding hop — the split the
	// boundary pre-dismissal and its quantified recommendation both key on.
	ChainKind string `json:"chain_kind,omitempty"`
	// DerivedFrom names the variable that owns the null source when the
	// candidate variable is only a value-preserving copy/cast of it
	// (`q = (T *)param`), so the classifier attributes the contract to the
	// right variable.
	DerivedFrom string `json:"derived_from,omitempty"`
	// DerefLines lists every line at which the candidate's variable is
	// dereferenced (first = Target.Line). One candidate still means one finding;
	// this is the sink blast radius the classifier and the fix suggestion need.
	DerefLines []int `json:"deref_lines,omitempty"`
	// ChainFunctions lists the other functions folded into this candidate by
	// cross-function chain-dedup (same nullable root through a forwarding chain).
	ChainFunctions []string `json:"chain_functions,omitempty"`
	// ClusterSites lists the other (function:line) occurrences folded into this
	// candidate by shape-level clustering (VulnTypeSpec.ShapeKey): one row now
	// stands for the whole same-file family of the same defect shape.
	ClusterSites []string `json:"cluster_sites,omitempty"`
	// LeakChain/LeakShallowFree/LeakFieldAlloc/LeakObject carry the
	// global-container shallow-free facts (issue #255) so the report can render
	// a delete-path fix instead of an allocation-site leak suggestion.
	LeakChain       string `json:"leak_chain,omitempty"`
	LeakShallowFree string `json:"leak_shallow_free,omitempty"`
	LeakFieldAlloc  string `json:"leak_field_alloc,omitempty"`
	LeakObject      string `json:"leak_object,omitempty"`
	// IsCallResultDeref marks a dereference of a direct call result
	// (`f()->field`, `*f()`, `f()[i]`): the callee's body (when defined in
	// the scan) is embedded under ## Callee Definition.
	IsCallResultDeref bool               `json:"is_call_result_deref,omitempty"`
	Evidence          []EvidenceFragment `json:"evidence"`
	// Signature is the enclosing function's declared signature (parameter names
	// + types), so the AI can read the operand types without a source READ.
	Signature string `json:"signature,omitempty"`
	// FunctionStartLine/FunctionEndLine are the enclosing function's body span
	// (1-based, inclusive). The report layer's layered Code Context (issue #330)
	// embeds the WHOLE span for a candidate whose function is small enough
	// (≤ maxFunctionContextLines) — and always for integer-overflow up to
	// maxContextLines — otherwise it falls back to the ±20 local window. 0 =
	// span unknown.
	FunctionStartLine int `json:"function_start_line,omitempty"`
	FunctionEndLine   int `json:"function_end_line,omitempty"`
	// Contract carries the callee failure-contract provenance for an
	// unchecked-return candidate so the AI classifier can see — from the index
	// row or the evidence file alone — whether "the return is unchecked" is by
	// itself enough to confirm. "known": the pipeline holds a real contract (a
	// standard unchecked-return API, a declared allocator, or a body-verified
	// passthrough wrapper) — an unchecked call is a genuine CWE-252 defect.
	// "unknown": the callee is an allocator by NAME only (a `*_new` / `*_dup`
	// factory or copy helper, an `alloc` substring) whose failure behaviour is
	// unproven; it may be pool-, stack- or caller-buffer-backed and never fail,
	// so it must not be confirmed without evidence that the callee returns a
	// failure sentinel. Empty for every other vuln type.
	Contract string `json:"contract,omitempty"`
	// CalleeDefFile/CalleeDefLine/CalleeDefEndLine/CalleeDefSignature carry the
	// unchecked-return callee's definition location and body span for
	// contract@unknown candidates: the classifier must prove the callee returns
	// a failure sentinel, and the definition is frequently in ANOTHER file
	// (static factory in pool.c called from server.c), so the report embeds the
	// body rather than sending the classifier on a source-READ search. Empty
	// CalleeDefFile = no definition in the scan (external/library callee).
	CalleeDefFile      string `json:"callee_def_file,omitempty"`
	CalleeDefLine      int    `json:"callee_def_line,omitempty"`
	CalleeDefEndLine   int    `json:"callee_def_end_line,omitempty"`
	CalleeDefSignature string `json:"callee_def_signature,omitempty"`
	// SecondCalleeDef* carry the double-free second release helper's definition
	// (the unconditional cleanup call), embedded beside the conditional first
	// helper's body.
	SecondCalleeDefFile    string `json:"second_callee_def_file,omitempty"`
	SecondCalleeDefLine    int    `json:"second_callee_def_line,omitempty"`
	SecondCalleeDefEndLine int    `json:"second_callee_def_end_line,omitempty"`
	// DivisorInterval renders the range engine's tighter-than-top interval
	// for a divide-by-zero divisor it could not clear (contains 0), e.g.
	// "[0, 1]". DivisorCallers summarizes the direct-call-site census for a
	// parameter divisor the verdict could not settle. Empty values mean the
	// engine had no fact worth reporting.
	DivisorInterval string `json:"divisor_interval,omitempty"`
	DivisorCallers  string `json:"divisor_callers,omitempty"`
	// SubCallers is the direct call-site census ("file.c:42, file.c:87") for an
	// unsigned_sub_underflow candidate — the sites whose caller-side precondition
	// guard can make the subtraction unreachable. Empty = no in-tree direct call
	// site binds the function.
	SubCallers string `json:"sub_callers,omitempty"`
	// CallChain is the concrete entry → … → this function call path (caller /
	// callee per hop + call site line), rendered as the call_path fragment when
	// present.
	CallChain []CallChainHop `json:"call_chain,omitempty"`
	// Callers is every in-tree direct caller of the candidate's function. A
	// function reached through several independent chains (a direct call AND a
	// callback registration) needs every caller shown, so a guard on one chain
	// is not applied to another chain's sink.
	Callers []string `json:"callers,omitempty"`
	// CallsiteSites is the bounded per-site breakdown backing CallsiteSummary
	// (file:line + literal/var/tainted class), rendered as a callsite_list
	// evidence fragment so the classifier sees the non-constant callers without
	// grepping the tree.
	CallsiteSites []CallSiteInfo `json:"callsite_sites,omitempty"`
	// CalleeNullCondition is the normalized condition under which an in-scan
	// nullable callee returns NULL (rendered as the retnull-cond@ hint).
	CalleeNullCondition string `json:"callee_null_condition,omitempty"`
	// Expression is the detector's full statement text (multi-line calls keep
	// their wrapped arguments), rendered in the evidence file's Location
	// section so a wrapped statement is not reduced to its first line.
	Expression string `json:"expression,omitempty"`
}

type TargetInfo struct {
	File     string `json:"file,omitempty"`
	Function string `json:"function"`
	Line     int    `json:"line"`
	Variable string `json:"variable"`
}

type EvidenceFragment struct {
	Type string `json:"type"`
	// Role classifies the fragment in the source→sink→path→condition chain so
	// the report can render a structured evidence narrative rather than a flat
	// list. Empty for generic fragments (rendered by Type).
	Role   string `json:"role,omitempty"`
	Detail string `json:"detail,omitempty"`
}

// VerdictFact is ONE distilled decisive fact for a candidate: the hint token
// it elaborates (when it has a token twin) plus a one-sentence answer with
// its provenance (file:line), e.g.
//
//	Token: "null@caller-arg"
//	Detail: "parameter `t` — caller `dispatch(t)` passes it unproven non-null (p5.c:119)"
//
// The distinction from EvidenceFragment: fragments are the narrative chain
// (source→sink→path→condition), VerdictFacts are the machine-distilled
// Q&A the classifier decides from — same registry vocabulary as the Hint,
// so the three rendering surfaces (index row, candidate file, re-review
// payload) stay coherent.
type VerdictFact struct {
	Token  string `json:"token,omitempty"`
	Detail string `json:"detail"`
}

type PipelineSummary struct {
	SeedCount       int            `json:"seed_count"`
	Filters         []FilterStats  `json:"filters"`
	FinalCount      int            `json:"final_count"`
	DedupedCount    int            `json:"deduped_count"`
	ShortCircuited  bool           `json:"short_circuited"`
	Dropped         []Dismissed    `json:"dropped,omitempty"`
	DroppedByReason map[string]int `json:"dropped_by_reason,omitempty"`
	// SeedRoutedByCategory counts seed events dropped BEFORE the filter chain
	// because their event category belongs to a sibling vuln type that shares
	// the same seed event (BUFFER_ACCESS write categories seed buffer-overflow,
	// read categories seed out-of-bounds). Keeping the breakdown makes the
	// raw-event reduction auditable: a type with seed_count==0 but a non-empty
	// SeedRoutedByCategory did receive events, it just routed them away.
	SeedRoutedByCategory map[string]int `json:"seed_routed_by_category,omitempty"`
	// ShapeFolded counts the candidates absorbed by shape-level clustering
	// (VulnTypeSpec.ShapeKey) after the filter chain: same-file occurrences of
	// one defect shape become one representative, so this number is the
	// review-budget saving, not a drop in evidence.
	ShapeFolded int `json:"shape_folded,omitempty"`
}

type FilterStats struct {
	Name        string `json:"name"`
	InputCount  int    `json:"input_count"`
	OutputCount int    `json:"output_count"`
	Error       string `json:"error,omitempty"`
}

type PlanResult struct {
	VulnerabilityType string          `json:"vulnerability_type"`
	Candidates        []EvidenceItem  `json:"candidates"`
	Summary           PipelineSummary `json:"summary"`
}

func (r *PlanResult) ToJSON() ([]byte, error) {
	return json.MarshalIndent(r, "", "  ")
}

func (r *PlanResult) CandidateCount() int {
	return len(r.Candidates)
}

// buildHint composes the compact verdict hint from the candidate's flow flags.
// It is deliberately terse: the classifier reads it from the _index.md row, and
// the exact statement is already in the Source column. "src@N" names the null
// source line (null-deref); "certain-null"/"maybe-null" is the null certainty
// tier; "tainted" marks an injection/taint source; "weak-guard" flags a partial
// guard that still needs human review. For divide-by-zero (which has none of
// those flow flags) it emits the divisor's syntactic shape ("divisor@bare" /
// "divisor@call" / "divisor@compound"), so the classifier can settle a bare
// divisor from the Source column instead of opening an evidence file per
// candidate — the per-candidate open that previously exhausted a subagent's
// turn budget before it could write. Deadlock emits the inversion pair
// ("locks@A|B", plus "reverse@<fn>"), and use-after-free/double-free emit the
// free line(s) ("free@N" / "free@N,M"), so those types are settled from the
// row too.
//
// Every type also gets its API and category when present ("api@<name>",
// "cat@<name>"), and uninit gets a "certain-uninit"/"maybe-uninit" tier, so no
// type's Hint column is a bare "—": a subagent should never have to open every
// evidence file just to learn what a candidate is.
func buildHint(c Candidate, spec *VulnTypeSpec) string {
	parts := buildHintParts(c, spec)
	if len(parts) == 0 {
		return "—"
	}
	return strings.Join(parts, " ")
}

// compactHintValue strips whitespace from a free-form source expression before
// it becomes a hint/verdict token value: hint tokens are space-separated, so a
// value like "n + 1" or "sizeof(struct x)" would otherwise split into fragments
// and break both the human reading and any token-wise grep.
func compactHintValue(s string) string {
	return strings.Join(strings.Fields(s), "")
}

// buildHintParts is the token-emitting core behind buildHint: it returns the
// ordered token sequence instead of the joined string, so newEvidenceItem can
// carry the decomposition (EvidenceItem.HintTokens) for the per-candidate
// "## Pipeline Tokens" rendering. Every token it emits must be declared in
// hintTokenRegistry (hint_tokens.go) — the guard test enforces it.
func buildHintParts(c Candidate, spec *VulnTypeSpec) []string {
	var parts []string
	if spec != nil {
		switch spec.Name {
		case "unchecked-return":
			// The decisive fact for this type is the callee's failure contract.
			// "contract@unknown" means the source is only the allocator NAME
			// heuristic (a `*_new`/`*_dup` factory, an `alloc` substring): the
			// "return is unchecked" observation alone is NOT a defect, so the
			// classifier must prove the callee returns a failure sentinel or
			// dismiss. "contract@known" is a real contract (standard API /
			// declared allocator / body-verified passthrough).
			if c.ContractKnown {
				parts = append(parts, "contract@known")
			} else {
				parts = append(parts, "contract@unknown")
				// The definition location for the contract@unknown proof burden:
				// the callee body is often in ANOTHER file, so the hint lets the
				// classifier jump straight to it. External callees (no definition
				// in the scan) get no token — the evidence file says so instead.
				if c.CalleeDefFile != "" {
					parts = append(parts, fmt.Sprintf("callee@%s:%d", filepath.Base(c.CalleeDefFile), c.CalleeDefLine))
				}
			}
			// A stored result whose only observable use is a `(void)` cast is a
			// deliberate discard — the failure is unobservable, so the classifier
			// dismisses from the row instead of reading the source to find the
			// (void)p (round3 idm_new_idmgr).
			if c.Consumed == "discard" {
				parts = append(parts, "discard")
			}
		case "dangerous-function":
			// The size of a bounded memory function (memcpy/memmove/memset) is
			// the decisive context: a compile-time-constant size is bounded
			// (usually safe → dismiss from the row); a variable size needs the
			// surrounding bound check (the Code Context ±20 lines shows it).
			if c.SizeHint != "" {
				parts = append(parts, "size@"+c.SizeHint)
				parts = append(parts, "size-kind@"+c.SizeKind)
			}
		case "null-deref":
			// The nullable-origin tier replaces this type's flat
			// certain-null/maybe-null pair (other types keep the shared
			// tokens): what the classifier must DO differs by tier.
			// cfg-proof / malloc-fail are machine-proved textbook CWE-476;
			// caller-arg needs the caller's contract; external-unknown is a
			// fail-open ASSUMPTION the AI must verify or dismiss.
			// array-buffer is a count-gated array buffer (`tree = (T *)
			// (resp->group_data)` gated by `resp->group_num`): it renders as
			// `array-buffer@<count-field>`, NOT `null@array-buffer`, so the
			// count field — the decisive fact — is the token's value.
			if c.NullOriginTier == "array-buffer" {
				parts = append(parts, "array-buffer@"+c.CountField)
			} else if c.NullOriginTier != "" {
				parts = append(parts, "null@"+c.NullOriginTier)
			}
			// The caller-null WITNESS (which caller passes NULL / forwards an
			// open parameter) is decisive — it lets the classifier check the
			// NAMED caller instead of reading source to trace the argument.
			if c.CallerNullDetail != "" {
				parts = append(parts, "caller-null@"+c.CallerNullDetail)
			}
			// A call-result dereference (`f()->field`) whose callee is
			// defined in the scan: the callee body decides whether its
			// return can be NULL, and it is embedded in the candidate file.
			// CalleeName covers both that path and the variable path
			// (`p = f(); p->field`) where the fixpoint proved the in-scan
			// callee nullable: the nullable-source filter sets CalleeName so
			// resolveCalleeDefs embeds the same body.
			if (c.IsCallResultDeref || c.CalleeName != "") && c.CalleeDefFile != "" {
				parts = append(parts, fmt.Sprintf("callee@%s:%d", filepath.Base(c.CalleeDefFile), c.CalleeDefLine))
			}

		case "crypto-misuse":
			// The detector's own rationale (weak algorithm name / key-size
			// observation) is the decisive fact — the API name alone does not
			// separate a weak cipher from a strong one.
			if c.CryptoReason != "" {
				parts = append(parts, "reason@"+c.CryptoReason)
			}
			if c.CryptoKeySize > 0 {
				parts = append(parts, fmt.Sprintf("key-size@%d", c.CryptoKeySize))
			}
		case "buffer-overflow", "out-of-bounds":
			// A layout-OOB candidate's decisive facts are the cast target struct,
			// the allocation size and the accessed field's offset+size — NOT the
			// generic buf@/idx@ pair (there `Index` is the field NAME, and no cap@
			// exists, so the generic wording would mislabel it as an index).
			if c.Category == "layout_oob_read" || c.Category == "layout_oob_write" {
				if c.StructType != "" {
					parts = append(parts, "struct@"+compactHintValue(c.StructType))
				}
				if c.AllocSize > 0 {
					parts = append(parts, fmt.Sprintf("alloc-size@%d", c.AllocSize))
				}
				if c.Index != "" {
					parts = append(parts, fmt.Sprintf("layout-field@%s:%d+%d", compactHintValue(c.Index), c.FieldOffset, c.FieldSize))
				}
				break
			}
			// The buffer/capacity/index triple is the verdict basis: a constant
			// index past cap@ is detector-proved; a variable index/copy size is
			// what the classifier must range-judge.
			if c.Array != "" {
				parts = append(parts, "buf@"+c.Array)
			}
			if c.Size > 0 {
				parts = append(parts, fmt.Sprintf("cap@%d", c.Size))
			}
			// The source buffer's capacity: a bounded source (both sides are
			// fixed-size globals/arrays) means the copy cannot overflow, which
			// the classifier settles from the row instead of a source read.
			if c.SrcCapacity > 0 {
				parts = append(parts, fmt.Sprintf("src-cap@%d", c.SrcCapacity))
			}
			idx := c.Index
			if idx == "" {
				idx = c.CopySize
			}
			if idx == "" {
				idx = c.SizeArgument
			}
			if idx != "" {
				parts = append(parts, "idx@"+compactHintValue(idx))
			}
			// The unchecked-external-index chain: the field the index came
			// from, the pointer member read out of the element, and the callee
			// the out-of-range element escapes to. Together they are the
			// CWE-125 → CWE-476 link the classifier states in its verdict.
			if c.IndexSource != "" {
				parts = append(parts, "idx-src@"+compactHintValue(c.IndexSource))
				// The upper bound is not provable in code. The disposition is
				// either "pending external constraint" (a config model / CLI
				// range / protocol guarantees the field's range — the model is
				// the evidence) or a real OOB; the AI names which.
				parts = append(parts, "external-bound@unverified")
			}
			if c.ElemField != "" {
				parts = append(parts, "elem-field@"+compactHintValue(c.ElemField))
			}
			if c.Escape != "" {
				parts = append(parts, "oob-escape@"+compactHintValue(c.Escape))
			}
			if n := len(c.ClusterSites); n > 0 {
				parts = append(parts, fmt.Sprintf("shape-cluster@%d", n))
			}
			if chain := candidateCWEChain(c, spec); chain != "" {
				parts = append(parts, "cwe-chain@"+strings.ReplaceAll(chain, " ", ""))
			}
		case "memory-leak", "resource-leak":
			// Global-container shallow free (issue #255): the candidate line is
			// the slot-clear (loss) line, not an allocation site, so the
			// allocation-centric alloc@/leak@/escape@ tokens would misstate it.
			// The chain, the shallow release and the field's allocation witness
			// are the verdict basis.
			if c.LeakChain != "" {
				parts = append(parts, "container-field@"+compactHintValue(c.LeakChain))
				if c.LeakShallowFree != "" {
					parts = append(parts, "shallow-free@"+compactHintValue(c.LeakShallowFree))
				}
				if c.LeakFieldAlloc != "" {
					parts = append(parts, "field-alloc@"+compactHintValue(c.LeakFieldAlloc))
				}
				break
			}
			// The verdict basis: WHERE the resource is acquired, HOW certain
			// the loss is (DefiniteLeak), and WHAT ownership-transfer channels
			// exist. escape@none + leak@definite is a CLOSED-WORLD conclusion
			// (no MODELED channel), not a machine proof — transfer-unknown@
			// names the unmodeled calls that may take ownership; a channel
			// that exists while the candidate survived means the CFG
			// proved a leak path bypasses it — that path is the judgment.
			if spec.Name == "memory-leak" {
				parts = append(parts, fmt.Sprintf("alloc@%d", c.Line))
			} else {
				parts = append(parts, fmt.Sprintf("acquire@%d", c.Line))
			}
			if c.DefiniteLeak {
				parts = append(parts, "leak@definite")
			} else {
				parts = append(parts, "leak@conditional")
			}
			if c.LeakEscapeKind != "" {
				parts = append(parts, "escape@"+c.LeakEscapeKind)
			}
			// The release sites that exist but do not cover the leak path —
			// the classifier checks that path against these lines.
			if c.LeakFreeLines != "" {
				parts = append(parts, "free@"+c.LeakFreeLines)
			}
			// Library-API family mismatches (xmlXPathFreeContext on an XPath
			// object, free() on an XPath context, cJSON_Delete on strdup's
			// block): the call exists but releases the WRONG family.
			if c.LeakFreeMismatch != "" {
				parts = append(parts, "free-mismatch@"+c.LeakFreeMismatch)
			}
			// Guarded conditional ownership transfers: the failure branch of
			// the guard is the leak path.
			if c.LeakTransferConditional != "" {
				parts = append(parts, "transfer-cond@"+c.LeakTransferConditional)
			}
			// Unmodeled calls that received the pointer as an argument but are
			// neither a recognized release nor a recognized transfer — the
			// closed-world blind spots the classifier must open the Code
			// Context to judge before confirming leak@definite.
			if c.LeakTransferUnknown != "" {
				parts = append(parts, "transfer-unknown@"+c.LeakTransferUnknown)
			}
			// A release on a borrowed pointer (cJSON_Delete on
			// cJSON_GetObjectItem's result, free on strstr's): an invalid
			// free of an object owned elsewhere.
			if c.LeakFreeOnBorrow != "" {
				parts = append(parts, "free-on-borrow@"+c.LeakFreeOnBorrow)
			}
		case "divide-by-zero":
			if c.Category == "int_min_div" {
				parts = append(parts, "dividend@INT_MIN")
				break
			}
			if shape := divisorShape(c.VariableName); shape != "" {
				parts = append(parts, "divisor@"+shape)
			}
			// The range engine's interval and the call-site census: an
			// interval NOT containing 0 never reaches here (the filter drops
			// it), so the classifier's job is the 0-endpoint reachability.
			if c.DivisorInterval != "" {
				parts = append(parts, "range@"+c.DivisorInterval)
			}
			if c.DivisorCallers != "" {
				parts = append(parts, "callers@"+c.DivisorCallers)
			}
		case "uninit":
			if c.SuspicionLevel == "confirmed" {
				parts = append(parts, "certain-uninit")
			} else if c.SuspicionLevel == "suspected" {
				parts = append(parts, "maybe-uninit")
			}
			// The storage facts: what kind of storage is uninitialized, where it
			// is declared, and — for a member/element read — WHICH field is read
			// (the Variable column names the base pointer, so without this the
			// classifier reads "p is uninitialized" when the read is `p->value`).
			if c.Origin != "" {
				parts = append(parts, "origin@"+c.Origin)
			}
			if c.DeclLine > 0 {
				parts = append(parts, fmt.Sprintf("decl@%d", c.DeclLine))
			}
			if c.FieldPath != "" {
				parts = append(parts, "field@"+compactHintValue(c.FieldPath))
			}
			// The machine-proven write-path fact replaces the open-ended
			// "trace the write paths" burden. init@none is ONLY the strong
			// "never written" claim for a stack scalar (intra-procedural writes
			// are complete there); heap/struct storage may be initialized by the
			// allocating callee / memset / an output parameter the write-path
			// analysis cannot see, so it gets the honest init@unseen tier.
			// init@N + may-skip reduces the verdict to judging the loop condition.
			// init@error-path is the stronger interprocedural conditional-uninit
			// tier: an in-tree callee writes the storage only on some paths and
			// the caller discards its return, so the read can see unwritten
			// storage on the error path.
			switch c.InitWrite {
			case "none":
				if c.Origin == "heap_uninit" || c.Origin == "struct_partial_uninit" {
					parts = append(parts, "init@unseen")
				} else {
					parts = append(parts, "init@none")
				}
			case "loop":
				if c.InitWriteLine > 0 {
					parts = append(parts, fmt.Sprintf("init@%d", c.InitWriteLine))
					parts = append(parts, "may-skip")
				}
			case "branch":
				parts = append(parts, "init@branch")
			case "cond":
				parts = append(parts, "init@error-path")
				if c.InitWriter != "" {
					if c.InitWriteLine > 0 {
						parts = append(parts, fmt.Sprintf("init-writer@%s:%d", c.InitWriter, c.InitWriteLine))
					} else {
						parts = append(parts, "init-writer@"+c.InitWriter)
					}
				}
			}
		case "argument-type":
			// The type triple is the whole verdict: what the callee expects,
			// what the caller actually passes, and the cast that bridges (or
			// papers over) the mismatch.
			if c.ExpectedType != "" {
				parts = append(parts, "expected@"+c.ExpectedType)
			}
			if c.ActualType != "" {
				parts = append(parts, "actual@"+c.ActualType)
			}
			if c.CastType != "" {
				parts = append(parts, "cast@"+c.CastType)
			}
		case "data-representation":
			if c.CastType != "" {
				parts = append(parts, "cast@"+c.CastType)
			}
		case "format-string":
			if c.FormatArg != "" {
				parts = append(parts, "fmt-arg@"+c.FormatArg)
			}
			// The caller-side census replaces the "a parameter is
			// attacker-reachable" assumption: all-literal callers pass
			// compile-time constants, var/tainted callers are the ones to
			// inspect.
			if c.CallsiteSummary != "" {
				parts = append(parts, "callsites@"+c.CallsiteSummary)
			}
		case "path-traversal":
			if c.Category == "world_writable_file" || c.Category == "world_writable_var" {
				if c.Mode != "" {
					parts = append(parts, "mode@"+c.Mode)
				}
				if c.Category == "world_writable_file" {
					parts = append(parts, "path@literal")
				} else {
					parts = append(parts, "path@var")
				}
				break
			}
			if c.PathExpr != "" {
				parts = append(parts, "path-arg@"+c.PathExpr)
			}
			if c.CallsiteSummary != "" {
				parts = append(parts, "callsites@"+c.CallsiteSummary)
			}
		case "injection":
			// A caller-defined sanitizer guarding the sink argument is a partial
			// validation signal, never a proof of safety — confirm from the row.
			if c.Sanitizer != "" {
				parts = append(parts, "sanitizer@"+c.Sanitizer)
			}
		case "hardcoded-secret":
			// The masked shape only — the report must not become the leak it
			// reports; the prefix + length is enough to judge the tier.
			if c.SecretValue != "" {
				parts = append(parts, "value-shape@"+maskSecret(c.SecretValue))
			}
		case "signal-handler":
			if c.VariableName != "" {
				parts = append(parts, "async-unsafe@"+c.VariableName)
			}
		case "stack-address-escape":
			// The verdict basis: which local escapes (object@), that it is
			// non-static (static@no — a static local is exempted at the detector
			// so it never reaches the AI), the channel (escape-kind@return is
			// a certain dangling pointer; return-opaque needs the typedef
			// target judged; store/async-arg needs a lifetime judge), and the
			// base's declared-type shape (base-kind@ — issue #263).
			if c.VariableName != "" {
				parts = append(parts, "object@"+c.VariableName)
			}
			if c.Storage != "" {
				parts = append(parts, "static@"+staticHintValue(c.Storage))
			} else {
				parts = append(parts, "static@no")
			}
			if c.Category != "" {
				parts = append(parts, "escape-kind@"+escapeKindLabel(c.Category))
			}
			if c.BaseKind != "" {
				parts = append(parts, "base-kind@"+c.BaseKind)
			}
		case "invalid-free":
			// The verdict basis: what kind of non-heap object the deallocator
			// argument is (pointee@), and — for an interior pointer — the heap
			// base allocation site (base@). Every shape is machine-proved, so
			// the classifier only verifies the statement matches.
			if c.PointeeKind != "" {
				parts = append(parts, "pointee@"+c.PointeeKind)
			}
			if c.BaseOrigin != "" {
				parts = append(parts, "base@"+c.BaseOrigin)
			}
			parts = append(parts, fmt.Sprintf("free@%d", c.Line))
		case "switch-fallthrough":
			if c.Category == "missing_default" {
				if c.EnumCoverage != "" {
					parts = append(parts, "enum@"+c.EnumCoverage)
				}
				if c.Reason != "" {
					parts = append(parts, "unhandled@"+c.Reason)
				}
				if c.StateVars != "" {
					parts = append(parts, "state@"+c.StateVars)
				}
				if c.DefaultKind != "" {
					parts = append(parts, "default@"+c.DefaultKind)
				}
			} else {
				parts = append(parts, "fall@yes")
				parts = append(parts, "comment@none")
				if c.CaseEnd != "" {
					parts = append(parts, "case_end@"+c.CaseEnd)
				}
			}
		case "unbounded-length-copy":
			if c.Origin != "" {
				parts = append(parts, "len-taint@"+c.Origin)
			}
			if c.APIName != "" {
				parts = append(parts, fmt.Sprintf("len-sink@%s:%d", c.APIName, c.Line))
			}
			if c.VariableName != "" {
				parts = append(parts, "alloc_size@"+c.VariableName)
			}
			parts = append(parts, "guard@none-upper")
		case "loop-bound":
			if c.LoopKind != "" {
				parts = append(parts, "loop-kind@"+c.LoopKind)
			}
			if c.LoopVar != "" {
				parts = append(parts, "loop-var@"+c.LoopVar)
			}
			if c.LoopBound != "" {
				parts = append(parts, "loop-bound@"+compactHintValue(c.LoopBound))
			}
			if c.Category == "unchecked_input_bound" {
				if c.LoopBoundKind != "" {
					parts = append(parts, "bound-src@"+c.LoopBoundKind)
				}
				parts = append(parts, "guard@none-upper")
			}
		case "loop-termination":
			// The verdict basis: the loop construct, the exit condition, and the
			// progress variable that must advance, plus the specific no-progress
			// mechanism. The classifier judges whether the variable can change
			// through a channel the pipeline could not model (alias / external
			// state), never confirm from the tokens alone.
			if c.LoopKind != "" {
				parts = append(parts, "loop-kind@"+c.LoopKind)
			}
			if c.LoopCondition != "" {
				parts = append(parts, "exit-cond@"+c.LoopCondition)
			}
			if c.VariableName != "" {
				parts = append(parts, "progress@"+c.VariableName)
			}
			switch c.Category {
			case "no_progress":
				parts = append(parts, "no-write")
			case "zero_step":
				parts = append(parts, fmt.Sprintf("zero-step@%d", c.ProgressLine))
			case "continue_bypass":
				parts = append(parts, fmt.Sprintf("cont-bypass@%d", c.ProgressLine))
			}
		case "blocking-while-locked":
			// The verdict basis: which lock is definitely held, where it was
			// acquired and released, and the blocking-capable call's category.
			// api@/cat@ (appended below) carry the call name and category; these
			// carry the lock-state proof the classifier judges against the Code
			// Context.
			if c.Mutex != "" {
				parts = append(parts, "held-lock@"+c.Mutex)
			}
			if c.LockLine > 0 {
				parts = append(parts, fmt.Sprintf("lock-line@%d", c.LockLine))
			}
			if c.UnlockLine > 0 {
				parts = append(parts, fmt.Sprintf("unlock-line@%d", c.UnlockLine))
			}
			if c.Category != "" {
				parts = append(parts, "blocking-reason@"+c.Category)
			}
		case "implicit-contract":
			if c.Subject != "" {
				parts = append(parts, "subject@"+c.Subject)
			}
			if c.CountField != "" {
				parts = append(parts, "count-field@"+c.CountField)
			}
			if c.EvidenceKind != "" {
				parts = append(parts, "evidence-kind@"+c.EvidenceKind)
			}
			// The self-guard's line: the field IS null-checked there, but the
			// deref at use_line sits outside it — the classifier sees the guard
			// structure from the row + Code Context instead of reading source.
			if c.GuardLine > 0 {
				parts = append(parts, fmt.Sprintf("self-guard@%d", c.GuardLine))
			}
			// The same-file sibling that null-checks the same field: the
			// same-TU comparison that turns the missing guard into an omission.
			if c.SiblingGuardFunc != "" {
				if c.SiblingGuardLine > 0 {
					parts = append(parts, fmt.Sprintf("sibling-guard@%s:%d", c.SiblingGuardFunc, c.SiblingGuardLine))
				} else {
					parts = append(parts, "sibling-guard@"+c.SiblingGuardFunc)
				}
			}
			// Shape-level clustering folded the same defect shape repeated in this
			// file into one row: N is how many other sites the one verdict covers.
			if n := len(c.ClusterSites); n > 0 {
				parts = append(parts, fmt.Sprintf("shape-cluster@%d", n))
			}
		case "sizeof-misuse":
			if c.VariableName != "" {
				parts = append(parts, "subject@"+c.VariableName)
			}
		case "integer-overflow":
			// unsigned_sub_underflow survivors have no same-function ordering
			// guard: the detector drops the tight `if (consumed <= total)` body
			// guard and UnsignedSubGuardFilter drops the entry-return guard, so
			// anything that reaches the hint has `guard@none`. The operand
			// provenance (`lhs@`/`rhs@` + `rhs-influenced` + `sink@`) is the
			// dataflow fact that lets the classifier judge the subtraction from
			// the _index row — `rhs@param`/`rhs-influenced` means the subtracted
			// amount is externally supplied (real underflow risk), `rhs@local`
			// without `rhs-influenced` means a bounded internal accumulator —
			// instead of opening the source to find the operand origins.
			if c.Category == "unsigned_sub_underflow" {
				if c.LHSKind != "" {
					parts = append(parts, "lhs@"+c.LHSKind)
				}
				if c.RHSKind != "" {
					parts = append(parts, "rhs@"+c.RHSKind)
				}
				if c.SubRHSInfluenced {
					parts = append(parts, "rhs-influenced")
				}
				if c.SubLHSInfluenced {
					parts = append(parts, "lhs-influenced")
				}
				if c.SubSink != "" {
					parts = append(parts, "sink@"+c.SubSink)
				}
				// The callee that produced the accumulator (`len +=
				// ase_sa_str_connect(...)`): its body decides whether the
				// subtraction can underflow, and it is often in another file.
				// resolveCalleeDefs embeds it; naming it here keeps the row
				// self-contained.
				if c.CalleeDefFile != "" {
					parts = append(parts, fmt.Sprintf("callee@%s:%d", filepath.Base(c.CalleeDefFile), c.CalleeDefLine))
				}
				if c.SubCallers != "" {
					parts = append(parts, "callers@"+c.SubCallers)
				}
				parts = append(parts, "guard@none")
			}
			// GAP-06 shift UB: the count-vs-width fact (shift_count@) and the
			// operand width (width@) settle a shift_count_ub row; the operand
			// kind (shift_base@signed-literal) + width settle a
			// shift_signed_overflow row.
			if c.Category == "shift_count_ub" {
				if c.ShiftCount != "" {
					parts = append(parts, "shift_count@"+c.ShiftCount)
				}
				if c.ShiftWidth != "" {
					parts = append(parts, "width@"+c.ShiftWidth)
				}
			} else if c.Category == "shift_signed_overflow" {
				if c.ShiftBase != "" {
					parts = append(parts, "shift_base@"+c.ShiftBase)
				}
				if c.ShiftWidth != "" {
					parts = append(parts, "width@"+c.ShiftWidth)
				}
			}
		case "deadlock":
			// The inversion pair and its reverse acquirer are the whole defect:
			// "locks@A|B" lets the classifier match the pair across functions
			// from the _index row alone.
			if c.MutexA != "" && c.MutexB != "" {
				parts = append(parts, "locks@"+c.MutexA+"|"+c.MutexB)
			}
			if c.ReverseFunc != "" {
				parts = append(parts, "reverse@"+c.ReverseFunc)
			}
		case "use-after-free":
			if c.FreeLine > 0 {
				parts = append(parts, fmt.Sprintf("free@%d", c.FreeLine))
			}
			// A conditional release helper (may-free): the freed state is
			// possible, not proved — the candidate stays suspected and the
			// classifier judges from the helper's embedded definition. cond@
			// names that helper, so it must ride the may-free gate only: a
			// MUST indirect release (callee frees unconditionally) or a field
			// free also carries a callee, but tagging it cond@ would claim the
			// release is conditional when it is a proved free.
			if c.MayFree {
				parts = append(parts, "may-free")
				if c.CalleeName != "" {
					parts = append(parts, "cond@"+c.CalleeName)
				}
			}
		case "double-free":
			if c.FirstFree > 0 && c.SecondFree > 0 {
				parts = append(parts, fmt.Sprintf("free@%d,%d", c.FirstFree, c.SecondFree))
			}
			// A conditional first release (a helper that frees only when its own
			// condition holds) is a POSSIBLE double free; the token stops the
			// classifier from treating the row as a proved defect.
			if c.MayFree {
				parts = append(parts, "may-free")
			}
			if c.CrossFunction {
				parts = append(parts, "cross-function")
			}
			// The conditional helper's name: its body decides the verdict. When
			// the helper is defined in the scan, its body is embedded under
			// ## Callee Definition — the classifier judges the conditional
			// release from that body instead of a whole-file source read.
			if c.FirstCallee != "" {
				parts = append(parts, "cond@"+c.FirstCallee)
				if c.CalleeDefFile != "" {
					parts = append(parts, fmt.Sprintf("callee@%s:%d", filepath.Base(c.CalleeDefFile), c.CalleeDefLine))
				}
			}
			// The SECOND release helper (the unconditional cleanup call): its
			// body decides "both frees on one path", embedded beside the first.
			if c.SecondCalleeDefFile != "" {
				parts = append(parts, fmt.Sprintf("second-callee@%s:%d", filepath.Base(c.SecondCalleeDefFile), c.SecondCalleeDefLine))
			}
		case "race-condition":
			// BuildEvidence already computed these facts; without them in the
			// Hint every race candidate needed an Evidence-file open just to
			// learn who races / where the lock ends. Each sub-shape carries the
			// pair that settles it:
			//   shared_data_race    -> threads@<fn> (+ instances@N, write@N)
			//   toctou_shared_state -> mutex@<name> lock@<lo>-<hi> (state write
			//                          at the candidate line is outside it)
			//   toctou              -> check@<fn>→use@<fn> arg@<expr>
			switch c.Category {
			case "shared_data_race":
				if c.ThreadFunctions != "" {
					parts = append(parts, "threads@"+c.ThreadFunctions)
				}
				if c.ThreadInstances > 0 {
					parts = append(parts, fmt.Sprintf("instances@%d", c.ThreadInstances))
				}
				if c.WriteLine > 0 {
					parts = append(parts, fmt.Sprintf("write@%d", c.WriteLine))
				}
			case "toctou_shared_state":
				if c.Mutex != "" {
					parts = append(parts, "mutex@"+c.Mutex)
				}
				if c.LockLine > 0 && c.UnlockLine > 0 {
					parts = append(parts, fmt.Sprintf("lock@%d-%d", c.LockLine, c.UnlockLine))
				}
			case "toctou":
				if c.CheckFunction != "" && c.UseFunction != "" {
					parts = append(parts, "check@"+c.CheckFunction+"→use@"+c.UseFunction)
				}
				if c.CheckPathArg != "" {
					parts = append(parts, "arg@"+c.CheckPathArg)
				}
			}
		}
	}
	// api@/cat@ sit RIGHT after the type-specific tokens (not at the tail):
	// the Hint column is markdownCell-truncated at 120 chars, and api@ (the
	// callee name) is the core classifier input for unchecked-return — the
	// longest hints are exactly that type's, so a tail position let the
	// callee name be the first thing the truncation ate.
	if c.APIName != "" {
		parts = append(parts, "api@"+c.APIName)
	}
	parts = appendContractHints(parts, c, userContracts())
	if c.Category != "" {
		parts = append(parts, "cat@"+c.Category)
	}
	if c.SourceLine > 0 {
		parts = append(parts, fmt.Sprintf("src@%d", c.SourceLine))
	}
	// A function reached through MORE THAN ONE caller chain needs every chain
	// visible: a guard on one chain (e.g. a count check in a direct caller) does
	// NOT protect the sinks reached through another (a callback target that
	// calls the same function with no check). Without this the classifier saw a
	// single `call chain:` hop and applied a sibling chain's guard — the
	// reported real null-deref that got dismissed.
	if len(c.CallChain) > 0 && len(c.Callers) > 1 {
		root := c.CallChain[0].Caller
		parts = append(parts, "chain-root@"+root)
		var siblings []string
		for _, fn := range c.Callers {
			if fn != root {
				siblings = append(siblings, fn)
			}
		}
		if len(siblings) > 0 {
			parts = append(parts, "sibling-callers@"+strings.Join(siblings, ","))
		}
	}
	// null-deref states its certainty through the null@<tier> token instead;
	// every other type keeps the shared certainty pair.
	if spec == nil || spec.Name != "null-deref" {
		switch {
		case c.HasDefiniteNull:
			parts = append(parts, "certain-null")
		case c.HasNullableSource:
			parts = append(parts, "maybe-null")
		}
	}
	if c.HasTaintSource {
		parts = append(parts, "tainted")
	} else if spec != nil && (spec.Name == "injection" || spec.Name == "format-string" || spec.Name == "path-traversal") {
		// Make the ABSENCE of a taint source explicit for the taint-based
		// types: a bare "no tainted token" is ambiguous (could mean "detector
		// did not run"), so the classifier used to read source to check for a
		// sanitizer/canonicalization that the pipeline never claimed to model.
		// taint@none says the pipeline looked and found none — the classifier
		// then judges the sink argument's API contract, not a guessed absence.
		parts = append(parts, "taint@none")
	}
	if c.GuardStrength == "weak" {
		parts = append(parts, "weak-guard")
	}
	// Every null-deref candidate that reaches the AI survived the
	// short-circuit guard filter: no same-function null guard precedes the
	// dereference (machine-verified absence). Tail position, like weak-guard.
	if spec != nil && spec.Name == "null-deref" {
		parts = append(parts, "guard@none")
	}
	for _, m := range c.MacroDefs {
		parts = append(parts, "macro@"+m.Name)
	}
	if c.MacroContext {
		parts = append(parts, "macro-context")
	}
	return parts
}

// candidateCWEChain returns the root-cause chain exported alongside the
// finding's own CWE. An out-of-bounds access that hands an element's pointer
// member (or the element address) to a downstream dereference is ONE defect —
// the missing bounds check is the fixable root cause, the wild/null pointer
// dereference is its consequence — so it stays one finding and carries the
// consequence CWE as chain metadata instead of a duplicate row.
func candidateCWEChain(c Candidate, spec *VulnTypeSpec) string {
	if c.ElemField == "" && c.Escape == "" {
		return ""
	}
	if spec.CWE == "" {
		return ""
	}
	return spec.CWE + " → CWE-476"
}

func newEvidenceItem(c Candidate, spec *VulnTypeSpec, fileName string) EvidenceItem {
	hintTokens := buildHintParts(c, spec)
	hint := "—"
	if len(hintTokens) > 0 {
		hint = strings.Join(hintTokens, " ")
	}
	item := EvidenceItem{
		Type:              spec.EvidenceType,
		VulnerabilityType: spec.Name,
		HasDefiniteNull:   c.HasDefiniteNull,
		MayFree:           c.MayFree,
		MacroContext:      c.MacroContext,
		MacroDefs:         c.MacroDefs,
		Target: TargetInfo{
			File:     fileName,
			Function: c.FunctionName,
			Line:     c.Line,
			Variable: c.VariableName,
		},
		APIName:    c.APIName,
		SourceLine: c.SourceLine,
		Category:   c.Category,
		BaseKind:   c.BaseKind,

		Array:          c.Array,
		Index:          c.Index,
		IndexSource:    c.IndexSource,
		CapacitySymbol: c.CapacitySymbol,
		Size:           c.Size,
		Hint:           hint,
		HintTokens:     hintTokens,
		Evidence:       spec.BuildEvidence(c),
		Signature:      c.FunctionSignature,

		NullOriginTier:    c.NullOriginTier,
		LeakChain:         c.LeakChain,
		LeakShallowFree:   c.LeakShallowFree,
		LeakFieldAlloc:    c.LeakFieldAlloc,
		LeakObject:        c.LeakObject,
		ChainKind:         c.ChainKind,
		IsCallResultDeref: c.IsCallResultDeref,
		DerivedFrom:       c.DerivedFrom,
		DerefLines:        c.DerefLines,
		ChainFunctions:    c.ChainFunctions,
		ClusterSites:      c.ClusterSites,

		FunctionStartLine: c.FuncStartLine,
		FunctionEndLine:   c.FuncEndLine,

		CalleeDefFile:      c.CalleeDefFile,
		CalleeDefLine:      c.CalleeDefLine,
		CalleeDefEndLine:   c.CalleeDefEndLine,
		CalleeDefSignature: c.CalleeDefSignature,

		SecondCalleeDefFile:    c.SecondCalleeDefFile,
		SecondCalleeDefLine:    c.SecondCalleeDefLine,
		SecondCalleeDefEndLine: c.SecondCalleeDefEndLine,

		DivisorInterval: c.DivisorInterval,
		DivisorCallers:  c.DivisorCallers,
		SubCallers:      c.SubCallers,

		CallsiteSites:       c.CallsiteSites,
		CalleeNullCondition: c.CalleeNullCondition,
		CallChain:           c.CallChain,
		Callers:             c.Callers,

		Expression: c.Expression,
		CWEChain:   candidateCWEChain(c, spec),
	}
	if spec.BuildVerdictFacts != nil {
		item.VerdictFacts = spec.BuildVerdictFacts(c)
	}
	for _, ln := range []int{c.SourceLine, c.DeclLine, c.FreeLine, c.FirstFree, c.SecondFree, c.UseLine, c.WriteLine} {
		if ln > 0 {
			item.SourceLines = append(item.SourceLines, ln)
		}
	}
	// Memory-leak release sites live in a comma-joined string (LeakFreeLines),
	// not an int field; widen the Code Context to cover them so a tail free (or
	// an indirect release through a business-named helper) is checkable in view
	// instead of only trusted as a free@N hint token (issue #281 M1 residual).
	for _, s := range strings.Split(c.LeakFreeLines, ",") {
		if ln, err := strconv.Atoi(strings.TrimSpace(s)); err == nil && ln > 0 {
			item.SourceLines = append(item.SourceLines, ln)
		}
	}
	// Unmodeled transfer calls ("api:line,...") must widen the Code Context too:
	// the whole point of transfer-unknown@ is that the classifier opens the
	// window and reads the call's contract, so the call line must be in view
	// (reuse the source→sink widening, same as free@N above).
	for _, s := range strings.Split(c.LeakTransferUnknown, ",") {
		if i := strings.LastIndex(s, ":"); i >= 0 {
			if ln, err := strconv.Atoi(strings.TrimSpace(s[i+1:])); err == nil && ln > 0 {
				item.SourceLines = append(item.SourceLines, ln)
			}
		}
	}
	if c.SuspicionLevel != "" {
		item.SuspicionLevel = c.SuspicionLevel
	} else {
		item.SuspicionLevel = spec.DefaultSuspicion
	}
	if spec.Name == "unchecked-return" {
		if c.ContractKnown {
			item.Contract = "known"
		} else {
			item.Contract = "unknown"
		}
	}
	if c.GuardStrength == "weak" {
		item.Evidence = append(item.Evidence, EvidenceFragment{
			Type:   "weak_guard",
			Detail: "guard exists but is insufficient (partial protection, needs AI review)",
		})
	}
	// A concrete cross-function chain replaces the "reachable from entry"
	// one-liner: the reviewer sees WHICH callers led here, hop by hop, instead
	// of re-deriving the flow from the call graph.
	if len(c.CallChain) > 0 {
		for i := range item.Evidence {
			if item.Evidence[i].Type == "call_path" {
				item.Evidence[i].Detail = renderCallChain(c.CallChain)
				// A function reached through SEVERAL independent chains must say
				// so: a guard on one chain does not protect the sinks reached
				// through another. The classifier previously saw one chain hop
				// and applied a sibling chain's guard (a real null-deref that
				// got dismissed). Reuse the call_path type so the evidence
				// contract needs no new fragment vocabulary.
				if len(c.Callers) > 1 {
					var siblings []string
					for _, fn := range c.Callers {
						if fn != c.CallChain[0].Caller {
							siblings = append(siblings, fn)
						}
					}
					if len(siblings) > 0 {
						item.Evidence = append(item.Evidence, EvidenceFragment{
							Type:   "call_path",
							Role:   "path",
							Detail: fmt.Sprintf("this function is ALSO called from %s — a SEPARATE caller chain; a guard on that chain's path does NOT protect the sinks reached here. Judge EVERY caller chain independently: confirm when any chain reaches the sink unguarded", strings.Join(siblings, ", ")),
						})
					}
				}
				break
			}
		}
	}
	return item
}

// renderCallChain renders the concrete cross-function call path as a compact
// hop list: "main → init (pool.c:42) → load_pool (pool.c:88) → pool_cmd_stat".
// The entry hop (a program entry / an exported function / an address-taken
// callback) carries no call-site line, so it renders as a bare name.
func renderCallChain(chain []CallChainHop) string {
	if len(chain) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("call chain: ")
	b.WriteString(chain[0].Caller)
	for _, h := range chain {
		if h.Line > 0 {
			fmt.Fprintf(&b, " → %s (%s:%d)", h.Callee, filepath.Base(h.File), h.Line)
		} else {
			fmt.Fprintf(&b, " → %s", h.Callee)
		}
	}
	return b.String()
}
