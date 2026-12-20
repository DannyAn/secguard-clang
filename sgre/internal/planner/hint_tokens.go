package planner

import (
	"fmt"
	"sort"
	"strings"
)

// HintTokenSpec declares ONE hint token: the canonical key (a prefix ending
// in "@" for value-bearing tokens like "src@", or an exact bare token like
// "maybe-null") and the consumer-facing description that states what the
// token means and how the classifier should act on it.
//
// This registry is the SINGLE SOURCE OF TRUTH for the Hint vocabulary. The
// _index.md legend and each candidate file's "## Pipeline Tokens" section
// are generated from it, and zz_hint_protocol_guard_test.go fails the build
// when any extension document (command-instructions.md, agent-body.md,
// SKILL.md) names a value-bearing token the registry does not carry. Before
// this registry existed the same legend was hand-copied into five places and
// drifted per type — the root cause of the "hint says X, skill says Y"
// class of classifier confusion.
//
// Adding a token: append a spec here (value-bearing keys end in "@"), emit
// it from buildHintParts, and reference it from the type's skill. Never
// hand-write the token into the markdown legend — generate it.
type HintTokenSpec struct {
	// Key is the canonical match key: "src@" (prefix, value-bearing) or
	// "maybe-null" (exact, bare).
	Key string
	// Display is the legend form shown in _index.md (e.g. "src@N",
	// "lock@<lo>-<hi>"). Empty = Key itself.
	Display string
	// Description explains the token to the classifier. "{value}" is
	// replaced with the token's value part in the per-candidate rendering.
	Description string
}

var hintTokenRegistry = []HintTokenSpec{
	// ---- shared across every type ----
	{Key: "src@", Display: "src@N", Description: "the null/taint source is assigned at line {value}"},
	{Key: "sanitizer@", Display: "sanitizer@<fn>", Description: "a caller-defined validator `<fn>` guards the sink argument — judge whether `<fn>` is a complete whitelist (dismiss) or a partial blacklist that misses `|`/`$()`/backticks (confirm); its body is in the scan"},
	{Key: "certain-null", Description: "the null is CFG-proved definite (assigned NULL, no intervening reassignment)"},
	{Key: "maybe-null", Description: "the source is possibly null — a nullable origin, NOT a proof; judge the source itself"},
	{Key: "tainted", Description: "the value is user/attacker-controlled (an injection/taint source)"},
	{Key: "taint@none", Description: "the pipeline's taint analysis did NOT connect a user source (argv/getenv/network/…) to this sink — judge from the ## Location signature whether the sink argument is a public entry-point parameter (attacker-reachable → confirm) or an internal/trusted value (dismiss); NOT 'proven safe'"},
	{Key: "weak-guard", Description: "a guard exists but only partially protects (scope misses the deref); verify its scope before dismissing"},
	{Key: "macro-context", Description: "a function-like macro is in play — verify the macro's contract before confirming; never confirm from the Source column alone (the macro's body is under `## Macro Definition` when the scan indexed its header, otherwise resolve it with `secguard def`)"},
	{Key: "macro@", Display: "macro@<name>", Description: "a project macro referenced by the candidate statement or its embedded callee; the `#define` body is embedded in the candidate file's `## Macro Definition` — judge the expansion, no grep"},
	{Key: "chain-root@", Display: "chain-root@<fn>", Description: "the entry function of the caller chain this candidate was found on: {value} — the sinks are reached from THIS chain"},
	{Key: "sibling-callers@", Display: "sibling-callers@<fn1,fn2>", Description: "the candidate's function is ALSO called from these independent chains: {value} — a guard on a sibling chain's path does NOT protect this candidate's sinks; judge EVERY caller chain separately and confirm when any chain reaches the sink unguarded"},
	{Key: "api@", Display: "api@<name>", Description: "the callee/API in play: {value}"},
	{Key: "cat@", Display: "cat@<name>", Description: "the detector's sub-category: {value}"},

	// ---- unchecked-return ----
	{Key: "contract@known", Description: "the callee's failure contract is proven (standard unchecked-return API / declared allocator / body-verified wrapper): an unchecked return is a genuine CWE-252 defect"},
	{Key: "contract@unknown", Description: "the callee is an allocator by NAME only (`alloc` substring, `*_new`/`*_dup` factory): prove it returns a failure sentinel (NULL/-1/error code) or dismiss"},
	{Key: "user-contract@", Display: "user-contract@<symbol>", Description: "the user declared a contract for the external symbol {value} in secguard.toml [contracts] — judge from the declared semantics (takes-ownership@ / outparam@ / release@ below), do NOT deep-dive a body the scan cannot see"},
	{Key: "takes-ownership@", Display: "takes-ownership@<param>", Description: "the callee takes ownership of parameter {value}: the caller must NOT release that object afterward (a leak/double-free candidate on it is dismissed)"},
	{Key: "outparam@", Display: "outparam@<param>", Description: "the callee writes through parameter {value} (an output parameter): a caller passing &var to it treats var as initialized (an uninit candidate on it is dismissed)"},
	{Key: "release@", Display: "release@<mode>", Description: "the callee releases an owned resource per {value} (on-success / on-error / always) — judge the caller's release duty from this contract, not from a body read"},
	{Key: "discard", Description: "the return value is stored then explicitly `(void)`-cast away — the programmer deliberately discards it, so the ignored failure is unobservable: dismiss from the row, no source read"},
	{Key: "callee@", Display: "callee@<file>:<line>", Description: "the callee's definition location in the scan ({value}); its body is embedded in the candidate file's `## Callee Definition`"},
	{Key: "second-callee@", Display: "second-callee@<file>:<line>", Description: "double-free: the SECOND release helper's definition ({value}) — its body is embedded in the candidate file's `## Second Callee Definition`; judge whether both frees can execute on one path from these two bodies"},

	// ---- null-deref ----
	// The nullable-origin tier replaces the flat certain-null/maybe-null pair
	// for this type: what the classifier must DO differs by tier, so the tier
	// is the first thing it reads.
	{Key: "null@cfg-proof", Description: "the CFG proves a NULL definite assignment reaches this dereference — machine-proved CWE-476, verify nothing. EXCEPTION: when `macro-context` is also present the CFG did not expand the function-like macro, so an iteration/accessor macro may have assigned the variable; the suspicion level is demoted to suspected and the macro's contract decides it"},
	{Key: "null@malloc-fail", Description: "the null source is a PROVEN-nullable call result (allocator / known maybe-null libc / a callee whose body provably returns NULL): an unchecked dereference is a textbook CWE-476"},
	{Key: "null@caller-arg", Description: "the null source is an inter-procedural caller argument (not proven non-null) — judge whether that caller can pass NULL"},
	{Key: "caller-null@", Display: "caller-null@<why>", Description: "the inter-procedural caller-null WITNESS for a null@caller-arg candidate: {value} — it names the specific caller that passes NULL / forwards an open parameter, and (when present) the caller's enclosing branch (switch(...) case X / if ...). Compare that branch against the dereference's branch in the Code Context to prove the NULL never reaches it — no grep for the case label"},
	{Key: "size@", Display: "size@<expr>", Description: "the size argument of a banned bounded-memory function (memcpy/memmove/memset): {value} — judge bounded vs the destination capacity"},
	{Key: "size-kind@", Display: "size-kind@<const|var>", Description: "const = the size argument is a compile-time constant (bounded by construction, usually safe — dismiss unless it provably exceeds the destination); var = the size is a variable whose bound must be checked against the destination capacity (read the embedded Code Context ±20 lines for the guard, do NOT read the whole file)"},
	{Key: "null@callback-entry", Description: "the null value flows from a function registered via a function-pointer (ADDR_TAKEN) with zero in-tree direct call sites (the candidate itself or the root of its forwarding chain) — the parameter nullability is an external registration contract, not an open call chain. NON-PROVING: a boundary scan pre-dismisses it (a forwarding chain rooted at this registration is the same contract); if it reaches you, the registrar's call site is the decisive fact — verify it passes a non-null context (dismiss) or can pass NULL (confirm)"},
	{Key: "null@opaque-origin", Description: "the null source is a contract the scan tree cannot see (an external caller's argument / a field value of an externally-defined type) — the pipeline only ASSUMES it may be NULL. NON-PROVING: a boundary scan pre-dismisses it even when the function has in-tree callers (an in-tree caller does not prove the external contract non-null); if it reaches you, judge whether the external contract can actually yield NULL"},
	{Key: "null@assumed-return", Description: "the callee's nullability is a FAIL-OPEN assumption (it returns a parameter, a field, or an unknown call). NON-PROVING: a boundary scan pre-dismisses it even when the function has in-tree callers; if it reaches you, its body is embedded — judge whether that value can actually be NULL rather than treating the tier as proof"},
	{Key: "retnull-cond@", Display: "retnull-cond@<expr>", Description: "the callee returns NULL ONLY when this condition holds (its body is under ## Callee Definition) — a call inside the branch that excludes the condition cannot yield NULL; compare it with the enclosing branch in the Code Context and dismiss when they are mutually exclusive"},
	{Key: "null@external-unknown", Description: "the ONLY null source is an unproven external call — an analyzer fail-open ASSUMPTION, not evidence: verify the callee can return NULL or dismiss"},
	{Key: "null@global-null", Description: "the null source is a file-scope `static` pointer initialized to NULL (or zero-initialized) and never reassigned in its translation unit — the dereference is a real CWE-476 unless a function-like macro the parser cannot expand writes the pointer; the static linkage rules out another translation unit"},
	{Key: "array-buffer@", Display: "array-buffer@<count-field>", Description: "the null source is a count-gated array buffer: the dereferenced pointer field is valid only while the paired count/length field {value} is > 0 — count == 0 ⇒ the buffer is NULL/empty, so a dereference on a chain that never checks {value} is a real NULL dereference (confirm); dismiss only when the SAME chain checks {value} before the dereference. The count/data name pairing is a heuristic SIGNAL, not a proof — verify {value} actually gates this buffer before confirming"},

	// ---- crypto-misuse ----
	{Key: "reason@", Display: "reason@<text>", Description: "the detector's specific finding rationale: {value} (the algorithm/key weakness it observed — judge from this, not from the API name alone)"},
	{Key: "key-size@", Display: "key-size@N", Description: "the observed key size in bytes: {value} (below 16 bytes / 128 bits is under the modern-cipher minimum)"},

	// ---- buffer-overflow / out-of-bounds ----
	{Key: "struct@", Display: "struct@<name>", Description: "layout OOB (CWD-SUB-1038): the pointer was cast from a constant-size allocation to this struct type: {value} — the cast target whose computed field extent exceeds the allocation"},
	{Key: "alloc-size@", Display: "alloc-size@N", Description: "layout OOB: the allocation size in bytes is {value} — compare it with the accessed field's offset+size (a larger allocation makes the access legal, dismiss)"},
	{Key: "layout-field@", Display: "layout-field@<name>:<offset>+<size>", Description: "layout OOB: the accessed field and its computed byte offset/size ({value}) — the access end is offset+size; the layout uses the default ABI in Phase 1, so a packed/custom-ABI layout or a typedef-resolution difference can explain an apparent overflow"},
	{Key: "buf@", Display: "buf@<name>", Description: "the buffer being written/read: {value} — the resolved array or allocation name"},
	{Key: "cap@", Display: "cap@N", Description: "the buffer's known capacity in elements: {value} (from the array declaration or allocation size)"},
	{Key: "idx@", Display: "idx@<expr>", Description: "the access index, copy size, or declared size argument: {value} — a constant past cap@ is detector-proved; a variable one needs your judgment of its reachable range"},
	{Key: "src-cap@", Display: "src-cap@N", Description: "the SOURCE buffer's known capacity in elements: {value} — a source that is itself a bounded fixed-size global/array cannot feed more bytes than this (a `strcpy(g_dst, g_src)` with src-cap@ ≤ cap@ is bounded, dismiss)"},
	{Key: "idx-src@", Display: "idx-src@<field>", Description: "the index is read from struct field {value} and no bounds check against cap@ dominates the access — judge the field's real range: an unvalidated external/config index reaching cap@ or beyond confirms the out-of-bounds access; a bounded field or a validated caller contract dismisses"},
	{Key: "external-bound@unverified", Description: "the index's upper bound is NOT provable in code. If an external model guarantees the field's range (a YANG leaf range, a CLI value table, a bounded nesting template / protocol contract), record the verdict as dismissed — 'pending external constraint: <model>' — and cite the model; when nothing outside the code bounds the value, confirm the out-of-bounds access. One verdict covers every site listed under `## Clustered Sites` (`shape-cluster@N`): the index-source field and the array capacity are the same judgment, so do not re-judge each site"},
	{Key: "elem-field@", Display: "elem-field@<member>", Description: "the indexed element's pointer member {value} is read at the access site — out-of-range memory yields an indeterminate pointer, so its downstream dereference is the null-deref leg of the chain"},
	{Key: "oob-escape@", Display: "oob-escape@<callee>", Description: "the out-of-bounds element (or its address) is passed to callee {value}; when the callee reads a pointer member from it, the OOB element feeds the downstream null-deref sink (CWE-125 → CWE-476)"},
	{Key: "cwe-chain@", Display: "cwe-chain@CWE-125→CWE-476", Description: "the machine-readable root-cause chain exported with this ONE finding: {value} — the first CWE is the fixable root cause (missing bounds check), the second is the consequence the verdict must state; do not open a second finding for the consequence"},

	// ---- divide-by-zero ----
	{Key: "divisor@", Display: "divisor@<shape>", Description: "the divisor's shape: {value} (`bare` = plain identifier, `call` = call result, `compound` = complex expression, `field`/`global` = struct member / module global). EVERY shape — including `bare` and `field` — requires the ±20-line Code Context before confirming: the pipeline already dropped the divisors it could prove non-zero, so a guard the model cannot see (a disjunctive `if (x == 0 || y == 0) return;`, a helper predicate) is exactly what the window shows"},
	{Key: "range@", Display: "range@[lo,hi]", Description: "the range engine's provable interval for the divisor: {value} — it contains 0 (else the filter would have dropped the row); judge whether the 0 endpoint is reachable"},
	{Key: "callers@", Display: "callers@<summary>", Description: "the direct call-site census for the candidate's function: {value} — for a parameter divisor these are the callers to check for a 0 argument; for an integer-overflow subtraction these are the sites whose caller-side guard (e.g. `if (p->len > off) return;` before the call) can make the underflow unreachable — enumerate EACH site and judge its guard before confirming"},
	{Key: "dividend@", Display: "dividend@INT_MIN", Description: "int_min_div: the dividend is provably INT_MIN ({value}) — a 32-bit signed INT_MIN divided by -1 is a certain CWE-190 signed overflow (INT_MIN / -1 overflows to INT_MIN)"},

	// ---- uninit ----
	{Key: "certain-uninit", Description: "the read is provably uninitialized (three-layer converged)"},
	{Key: "maybe-uninit", Description: "the read may be uninitialized — weaker tier; trace the write paths"},

	// ---- integer-overflow ----
	{Key: "shift_count@", Display: "shift_count@<N>=width", Description: "shift UB: the shift count is {value} — a count at/above the type width or negative is a certain CWE-758 undefined behavior"},
	{Key: "shift_base@", Display: "shift_base@<kind>", Description: "shift UB: the shifted operand's kind: {value} — `signed-literal` means a signed integer literal left-shifted past its signed range (CWE-190)"},
	{Key: "width@", Display: "width@N", Description: "shift UB: the shifted operand's bit width after C integer promotion: {value} — the count is compared against this width"},
	{Key: "lhs@", Display: "lhs@<kind>", Description: "integer-overflow left operand provenance: {value} (param/local/global/deref/subscript/const/expr)"},
	{Key: "rhs@", Display: "rhs@<kind>", Description: "subtrahend provenance: {value} — `rhs@param`/`rhs-influenced` means externally supplied (real underflow risk)"},
	{Key: "rhs-influenced", Description: "the subtracted amount is caller/attacker-controlled"},
	{Key: "lhs-influenced", Description: "the left operand is caller/attacker-controlled"},
	{Key: "sink@", Display: "sink@<kind>", Description: "where the subtraction result flows: {value} (call_arg/assign)"},
	{Key: "guard@none", Description: "no same-function guard survived the filters (ordering guard for integer-overflow, null guard for null-deref) — machine-verified absence of a MODELLED guard, do not spend a read looking for one; a guard the model cannot see is still possible. divide-by-zero never carries this token: its zero guard is judged from the Code Context"},

	// ---- deadlock ----
	{Key: "locks@", Display: "locks@A|B", Description: "deadlock: this function locks {value} in that order; match the inversion pair across functions"},
	{Key: "reverse@", Display: "reverse@<fn>", Description: "function {value} acquires the same locks in the opposite order"},

	// ---- race-condition ----
	{Key: "threads@", Display: "threads@<fn>", Description: "shared-data race: thread functions accessing the data: {value}"},
	{Key: "instances@", Display: "instances@N", Description: "distinct thread instances: {value}"},
	{Key: "write@", Display: "write@N", Description: "the conflicting write is at line {value}"},
	{Key: "mutex@", Display: "mutex@<name>", Description: "toctou_shared_state: mutex {value} guards the state"},
	{Key: "lock@", Display: "lock@<lo>-<hi>", Description: "the critical-section span lines {value} (the candidate's state write sits outside it)"},
	{Key: "check@", Display: "check@<fn>", Description: "TOCTOU check call: {value} (paired with the use call)"},
	{Key: "use@", Display: "use@<fn>", Description: "TOCTOU use call: {value}"},
	{Key: "arg@", Display: "arg@<expr>", Description: "the argument checked then used: {value}"},

	// ---- use-after-free / double-free / leaks ----
	// The `free-mismatch@` / `transfer-cond@` / `free-on-borrow@` keys MUST
	// precede `free@`: matchHintToken resolves by first-prefix-in-registry-order,
	// so a later `free-mismatch@` would otherwise be shadowed by `free@`.
	{Key: "free-mismatch@", Display: "free-mismatch@<api>", Description: "a release exists but frees the WRONG allocator family ({value}) — e.g. free() on an XPath context or cJSON_Delete on a strdup block; the call does not release this object"},
	{Key: "transfer-cond@", Display: "transfer-cond@<guard>", Description: "an ownership transfer is CONDITIONAL ({value}) — the branch that skips the transfer is the leak path; judge whether that branch is reachable"},
	{Key: "free-on-borrow@", Display: "free-on-borrow@<api>", Description: "the release targets a BORROWED pointer ({value}) — e.g. cJSON_Delete on cJSON_GetObjectItem's result or free on strstr's; an invalid free of an object owned elsewhere, not a leak"},
	{Key: "free@", Display: "free@N / free@N,M", Description: "the free site line(s): {value} (one for use-after-free, two for double-free; on a leak candidate they are the release sites that exist but do not cover the leak path)"},
	{Key: "may-free", Description: "the release is conditional (a release helper frees only on some paths) — the verdict is possible, not proved"},
	{Key: "cond@", Display: "cond@<helper>", Description: "the first-release helper: {value} — conditional only when `may-free` is also present; its body decides whether the release runs on all or some paths"},
	{Key: "cross-function", Description: "double-free: the two free sites are in different functions through a return-dangling alias — judge whether they are the same object; do not dismiss solely because the functions differ"},

	// ---- memory-leak / resource-leak ----
	// The verdict basis for a leak: the acquire line, the certainty tier
	// (DefiniteLeak), and the ownership-release channel state. The channel
	// split is what separates the two classifier actions: "no MODELED channel
	// at all" (escape@none + leak@definite) is a closed-world conclusion, NOT
	// a machine proof — an unmodeled callee may still release/transfer the
	// value, and transfer-unknown@ names exactly those calls; "a channel
	// exists but the CFG proved a leak path bypasses it" is where the judgment
	// lives.
	{Key: "alloc@", Display: "alloc@N", Description: "the allocation site line: {value} (memory-leak)"},
	{Key: "acquire@", Display: "acquire@N", Description: "the resource acquisition site line: {value} (resource-leak)"},
	{Key: "leak@definite", Description: "the closed-world analysis found no MODELED free/escape/transfer on any path from the allocation to function exit — an unmodeled callee may still release or transfer the value; judge the transfer-unknown@ calls before confirming"},
	{Key: "leak@conditional", Description: "a release channel exists but the CFG proved a leak path bypasses it — judge that path (error/early-return) against free@/escape@"},
	{Key: "transfer-unknown@", Display: "transfer-unknown@<api>:<line>", Description: "an UNMODELED call received the pointer as an argument ({value}) but is neither a recognized release nor a recognized ownership transfer — it MAY take ownership (a container store, tree mount, BIO handover, out-param wrapper); open the Code Context and judge that call's contract, never confirm from leak@definite alone"},
	{Key: "escape@return", Description: "the value is returned to the caller somewhere (an ownership transfer exists) — the leak path must be a NON-returning path"},
	{Key: "escape@store", Description: "the value is stored into a non-local (global/parameter/container) somewhere — the leak path must bypass that store"},
	{Key: "escape@none", Description: "the pipeline found no MODELED ownership-transfer channel in the function — an unmodeled callee may still take ownership (see transfer-unknown@); NOT 'proven no transfer'"},
	// Global-container shallow free (issue #255): the leak is not at the
	// candidate line's allocation — it is the deletion path of an object the
	// global container owns.
	{Key: "container-field@", Display: "container-field@<slot>-><obj>-><obj>-><field>", Description: "the leaked block is reachable ONLY through this global-container reference chain ({value}): the deletion path released the outer object without releasing this field, then cleared the slot. Confirming: free the field BEFORE (or inside) the outer release, or make the release helper deep-free its members. Dismiss only when a destructor that releases the field is reachable on the same path — the deletion path shown in the Code Context is the fact to check"},
	{Key: "shallow-free@", Display: "shallow-free@<api>:<line>", Description: "the outer object's release call ({value}) that freed the object but not the leaked field — compare it with the Code Context to confirm no field release sits on that path"},
	{Key: "field-alloc@", Display: "field-alloc@<function>:<line>", Description: "where the leaked field's block is allocated ({value}); the slot-clear line in the Code Context is where its last reference is dropped, so the fix belongs on that release path"},

	// ---- uninit (storage facts) ----
	{Key: "origin@", Display: "origin@<kind>", Description: "the uninitialized storage's kind: {value} (stack/heap/struct)"},
	{Key: "decl@", Display: "decl@N", Description: "the declaration line of the uninitialized storage: {value}"},
	{Key: "field@", Display: "field@<path>", Description: "the uninitialized read target is the member/element `{value}` — NOT the base pointer; the Code Context shows the read but NOT cross-function writes, so check the base object's factory before confirming"},
	// The write-path facts close the "trace the write paths" burden from the
	// row: init@none is machine-proved never-written (stack scalar only),
	// init@unseen is the honest weak tier for heap/struct storage whose
	// initializer may live in a callee and is pre-dismissed unless the
	// conditional-writer evidence below exists, init@error-path is that
	// evidence, and init@N + may-skip reduces the verdict to judging the loop
	// condition.
	{Key: "init@", Display: "init@none / init@unseen / init@error-path / init@branch / init@N", Description: "the initialization write state: {value} — `none` = the detector proved a stack scalar is never written before the read (confirm from the row); `unseen` = heap/struct storage with no in-function write found, but a cross-function factory/memset/output-param may have initialized it — this fail-open tier is pre-dismissed by default; `error-path` = an in-tree callee writes the storage only on some paths and the caller discards its return, so the read can see unwritten storage on the callee's error path (judge that path; see init-writer@); `branch` = an in-function write exists but only on a conditional branch, so the read can be reached on the path that skipped it (judge that branch); a line = the only write site"},
	{Key: "init-writer@", Display: "init-writer@<callee>:<line>", Description: "the conditional out-parameter writer behind an init@error-path row: {value} — the callee's early-return path skips the write and the caller did not guard the return; verify the read is reachable on that path (its body is embedded when in-scan)"},
	{Key: "may-skip", Description: "the only initialization writes sit inside a loop body the condition may skip on the first pass — judge the loop condition (in the Code Context window), nothing else"},

	// ---- argument-type / data-representation ----
	{Key: "expected@", Display: "expected@<type>", Description: "the callee's declared parameter type: {value}"},
	{Key: "actual@", Display: "actual@<type>", Description: "the argument's actual pointer type before any cast: {value}"},
	{Key: "cast@", Display: "cast@<type>", Description: "the explicit cast target type: {value} — a reinterpretation between incompatible pointer types"},

	// ---- signed-compare ----
	{Key: "sign@", Display: "sign@<a>-vs-<b>", Description: "the compared operand types: {value} — the type-width model proved a sign mismatch; apply the integer-promotion rule (rank vs int) to decide dead-guard vs dead-body"},

	// ---- dangerous-function ----
	{Key: "policy@", Display: "policy@<category>", Description: "the banned-function category: {value} (process_exit is the policy-flagged category; assert_usage still needs intent judgment; there is no banned_function category)"},

	// ---- format-string ----
	{Key: "fmt-arg@", Display: "fmt-arg@<expr>", Description: "the format argument expression: {value} — a non-literal (variable) format is the CWE-134 signal; a function PARAMETER is attacker-reachable only when callsites@ shows a non-constant argument or no in-tree call site — pair with callsites@ before confirming; a constant string literal → dismissed"},

	// ---- path-traversal ----
	{Key: "path-arg@", Display: "path-arg@<expr>", Description: "the path argument expression: {value} — judge whether a caller can inject `../`: a tainted source (paired with `tainted`) or a non-constant call-site argument (see callsites@) → confirmed; an internal/trusted path or an O_NOFOLLOW/dir_fd-anchored sink → dismissed"},
	{Key: "mode@", Display: "mode@<octal>", Description: "permission_setting: the chmod/fchmod mode argument {value} — the pipeline proved its other-write bit (0o002) is set"},
	{Key: "path@", Display: "path@<literal|var>", Description: "permission_setting: the chmod path shape {value} — `literal` (a non-temp fixed path) is a certain world-writable file (confirm); `var` (a variable path or fd) is suspected (umask filtering cannot be proven)"},

	// ---- format-string / path-traversal (caller-side census) ----
	{Key: "callsites@", Display: "callsites@<census>", Description: "the in-tree call-site census for the sink parameter: {value} — `N:all-literal` means every in-tree caller passes a compile-time constant → dismiss; `N:all-constant` means every caller passes a constant or an internally-built runtime buffer (fixed snprintf format, integer conversions only) → dismiss; `N:K-literal,J-var` means the var/tainted callers are where attacker input could enter → inspect those callers before confirming; absent means no in-tree call site binds the parameter (an external TU may call it)"},

	// ---- hardcoded-secret ----
	{Key: "value-shape@", Display: "value-shape@<masked>", Description: "the literal's masked shape (4-char prefix + length): {value} — judge placeholder (REPLACE…), test value (test…), or real credential"},

	// ---- signal-handler ----
	{Key: "async-unsafe@", Display: "async-unsafe@<fn>", Description: "the non-async-signal-safe call inside the handler: {value} (off the POSIX async-signal-safe list) — a certain CWE-479"},

	// ---- unbounded-length-copy ----
	{Key: "len-taint@", Display: "len-taint@<source-fn>:<line>", Description: "unbounded-length-copy: the length originates at {value} — a network/file read return value (the external trust boundary)"},
	{Key: "guard@none-upper", Description: "unbounded-length-copy: no upper-bound check dominates the sink (CFG proof) — the length is not clamped or range-checked before use; a `n < 0` check is NOT an upper bound"},
	{Key: "len-sink@", Display: "len-sink@<fn>:<line>", Description: "unbounded-length-copy: the length reaches {value} as an allocation/copy size argument"},
	{Key: "alloc_size@", Display: "alloc_size@<var>", Description: "unbounded-length-copy: the variable carrying the externally-sourced length: {value}"},

	// ---- loop-bound ----
	{Key: "loop-kind@", Display: "loop-kind@<for|while|do>", Description: "the loop construct: {value} (for loop-bound it is the loop whose bound is reported; for loop-termination the loop whose exit can stall)"},
	{Key: "loop-var@", Display: "loop-var@<name>", Description: "the loop induction variable: {value} (the LHS of the ascending condition `var < bound`)"},
	{Key: "loop-bound@", Display: "loop-bound@<expr>", Description: "the loop's upper-bound expression: {value} — for `unchecked_input_bound` this is the external value that controls the iteration count; for `bound_mul` it is an overflow-prone product"},
	{Key: "bound-src@", Display: "bound-src@<param|taint>", Description: "where the loop bound originates: {value} — `param` = a function parameter (a caller supplies the count), `taint` = a local assigned from an external-input source (recv/read/fscanf/getenv/…). The iteration count is not statically bounded, so judge whether the caller/source can supply a large value (confirm) or a business/protocol constraint bounds it (dismiss)"},

	// ---- stack-address-escape ----
	{Key: "object@", Display: "object@<name>", Description: "the non-static local whose address escapes: {value} — the pipeline already ruled out static storage, so a non-static local's frame dies at return"},
	{Key: "static@", Display: "static@<no|yes>", Description: "the local's storage class: {value} — `no` (auto) is the only shape the pipeline reports (a static local's storage outlives the frame, so it is exempted at the detector); the fact is surfaced so the classifier does not re-derive it"},
	{Key: "escape-kind@", Display: "escape-kind@<return|return-opaque|store|async-arg>", Description: "how the address escapes: {value} — `return` = a certain dangling pointer (confirm); `return-opaque` = the base's declared type is an opaque typedef, so the pipeline could not prove the address lands in this frame (judge the typedef target before confirming); `store`/`async-arg` = the address reaches a live location, so judge whether that location outlives the frame"},
	{Key: "base-kind@", Display: "base-kind@<pointer|array|struct|union|scalar|typedef_pointer|opaque>", Description: "the escaping local's declared-type shape: {value} — pointer/typedef_pointer means `&q->f` addresses the POINTEE (not this frame, dismiss); struct/union/scalar means it addresses the local object in this frame (confirm); opaque is a typedef whose target the scan tree cannot see (read the typedef)"},
	{Key: "pointee@", Display: "pointee@<stack|global-array|heap-offset>", Description: "invalid-free: the kind of object the deallocator is called on: {value} — the pipeline proved the argument is NOT a heap base pointer (confirm); read the pointee provenance before confirming the macro case"},
	{Key: "base@", Display: "base@<file>:<line>", Description: "invalid-free: the heap base allocation site of an offset pointer: {value} — the free releases an interior pointer, not the base the allocator returned"},

	// ---- switch-fallthrough ----
	{Key: "fall@yes", Description: "the switch case body is non-empty and its last statement does not terminate — control falls into the next case"},
	{Key: "comment@none", Description: "no exemption comment (`fall through` / `fallthrough`) sits between this case and the next — the pipeline already suppressed the documented-intent cases"},
	{Key: "case_end@", Display: "case_end@<kind>", Description: "the switch case's last statement kind: {value} — it does not break/return/goto, so the fallthrough is structural"},
	{Key: "enum@", Display: "enum@<name>(covered N/M)", Description: "the switch condition's enum type and coverage: {value} — not every enumerator is covered and there is no default; judge whether the uncovered members are unreachable (dismiss) or a real missing handler (confirm)"},
	{Key: "unhandled@", Display: "unhandled@<enum_gap|loop_progress|unhandled_state>", Description: "the CWE-478 missing_default sub-shape: {value} — enum_gap = an enum enumerator is uncovered with no default; loop_progress = a value the switch updates is read by the enclosing loop's continuation, so a missing case can stall the loop; unhandled_state = a state/status/type/error selector writes a variable consumed downstream with no effective default"},
	{Key: "state@", Display: "state@<v1,v2,...>", Description: "the state variables the switch writes that are consumed after the switch: {value} — an unhandled value leaves them stale or unset"},
	{Key: "default@", Display: "default@<none|empty>", Description: "the switch's default handling: {value} — `none` = no default; `empty` = a default whose body is a no-op (comment / `;` / bare break/continue), which does not handle the unknown value either"},

	// ---- implicit-contract / sizeof-misuse ----
	{Key: "subject@", Display: "subject@<name>", Description: "the entity the contract/judgment is about: {value} (the struct-pointer parameter for implicit-contract, the sizeof operand for sizeof-misuse)"},
	{Key: "self-guard@", Display: "self-guard@N", Description: "implicit-contract: the field IS null-checked at line {value}, but the reported deref sits outside that guard's scope — that scope gap is the defect; verify from the Code Context, no source read"},
	{Key: "count-field@", Display: "count-field@<name>", Description: "the count/length field gating the pointer use: {value} — the contract the function actually enforces"},
	{Key: "sibling-guard@", Display: "sibling-guard@<fn>:<line>", Description: "implicit-contract: a SAME-FILE sibling function `fn` null-checks the same field at {value} — the same-TU comparison that makes the missing guard an omission rather than the project's convention; judge whether the missing guard can actually see NULL"},
	{Key: "evidence-kind@", Display: "evidence-kind@self|sibling|sibling-weak", Description: "where the field's nullable treatment is proven: {value} — `sibling` = a function in the SAME FILE with the same parameter struct type null-checks it AND this function also self-guards the field (kept); a sibling-only reference is pre-dismissed (no self-guard); `self` = only this function checks it and its guard does not dominate the deref (pre-dismissed); `sibling-weak` = a type-anchored guard in ANOTHER file only (pre-dismissed)"},
	{Key: "shape-cluster@", Display: "shape-cluster@<N>", Description: "shape-level clustering folded {value} other same-file site(s) of the same defect shape into this candidate — for implicit-contract the shape is the field, access form, evidence tier and guard structure; for buffer-overflow/out-of-bounds it is the index-source field, array capacity and access flavor. One verdict covers the whole family; the folded `function:line` sites are listed under `## Clustered Sites` in this evidence file"},

	// ---- loop-termination ----
	{Key: "exit-cond@", Display: "exit-cond@<expr>", Description: "the loop's exit condition: {value} — the predicate that must eventually become false"},
	{Key: "progress@", Display: "progress@<var>", Description: "the exit-condition variable that must advance: {value}"},
	{Key: "no-write", Description: "the progress variable is never assigned or updated in the loop body/update clause, and there is no break/return/goto alternative exit — if the loop is entered the condition can never change"},
	{Key: "zero-step@", Display: "zero-step@N", Description: "the only write(s) to the progress variable are provable no-ops (first at line {value}) — the value cannot change"},
	{Key: "cont-bypass@", Display: "cont-bypass@N", Description: "a `continue` at line {value} precedes every progress write, so that back-edge skips the update"},

	// ---- blocking-while-locked ----
	{Key: "held-lock@", Display: "held-lock@<name>", Description: "the lock DEFINITELY held on every path to the blocking call: {value}"},
	{Key: "lock-line@", Display: "lock-line@N", Description: "the held lock's acquisition line: {value}"},
	{Key: "unlock-line@", Display: "unlock-line@N", Description: "the held lock's release line: {value} (0/absent when no release site is determinable)"},
	{Key: "blocking-reason@", Display: "blocking-reason@<category>", Description: "the blocking-capable call's category: {value} (network_io/file_io/process_wait/thread_wait/sync_wait/event_wait) — a signal, not proof that the call blocks"},
}

// matchHintToken resolves one emitted token against the registry: an exact
// bare-token match first, then the longest value-bearing prefix. It returns
// the spec, the value part ("" for bare tokens), and whether a spec matched.
func matchHintToken(token string) (HintTokenSpec, string, bool) {
	for _, spec := range hintTokenRegistry {
		if spec.Key == token {
			return spec, "", true
		}
	}
	for _, spec := range hintTokenRegistry {
		if strings.HasSuffix(spec.Key, "@") && strings.HasPrefix(token, spec.Key) {
			return spec, token[len(spec.Key):], true
		}
	}
	return HintTokenSpec{}, "", false
}

// DescribeHintToken renders one registry-annotated line for an emitted
// token, e.g. "`src@44` — the null/taint source is assigned at line 44". A
// token the registry does not carry renders as the bare token (never an
// empty string) so an unregistered emission stays visible in the output.
func DescribeHintToken(token string) string {
	spec, value, ok := matchHintToken(token)
	if !ok {
		return fmt.Sprintf("- `%s`", token)
	}
	desc := spec.Description
	if value != "" {
		desc = strings.ReplaceAll(desc, "{value}", value)
	}
	desc = strings.ReplaceAll(desc, "{value}", "<value>")
	return fmt.Sprintf("- `%s` — %s", token, desc)
}

// HintLegendLines renders the registry as the _index.md legend body (one
// line per token, in registry order). The workflow framing (binary verdict,
// Source-first classification, evidence-open fallback) stays in the report
// layer; this is only the token vocabulary.
func HintLegendLines() []string {
	lines := make([]string, 0, len(hintTokenRegistry))
	for _, spec := range hintTokenRegistry {
		display := spec.Display
		if display == "" {
			display = spec.Key
		}
		desc := strings.ReplaceAll(spec.Description, "{value}", "<value>")
		lines = append(lines, fmt.Sprintf("- `%s` — %s", display, desc))
	}
	return lines
}

// HintLegendForTokens renders the legend body for ONLY the registry entries a
// given emitted-token sequence actually uses (in registry order). The per-type
// _index.md legend calls this with the type's own token union instead of the
// whole registry, so a subagent reading `null-deref` never carries the
// deadlock/race/leak vocabulary — the full-registry legend was ~60 lines of
// mostly-irrelevant tokens on EVERY type's first read, the dominant context
// bloat before this. Bare tokens and value-bearing tokens both match their
// registry spec; a token the registry does not carry is skipped (the guard
// test fails the build before that can happen in a shipped build).
func HintLegendForTokens(tokens []string) []string {
	// used maps each value-bearing key to the DISTINCT values the type actually
	// emitted, so the legend renders `cat@` as `cat@<name>` — the detector's
	// sub-category: `secure_constraint_violation` | `secure_copy_overflow`
	// instead of a dead `<value>` placeholder (P1-4). Bare tokens have no value.
	used := make(map[string]map[string]bool, len(hintTokenRegistry))
	for _, tok := range tokens {
		spec, value, ok := matchHintToken(tok)
		if !ok {
			continue
		}
		if used[spec.Key] == nil {
			used[spec.Key] = map[string]bool{}
		}
		if value != "" {
			used[spec.Key][value] = true
		}
	}
	lines := make([]string, 0, len(used))
	for _, spec := range hintTokenRegistry {
		values, ok := used[spec.Key]
		if !ok {
			continue
		}
		display := spec.Display
		if display == "" {
			display = spec.Key
		}
		desc := spec.Description
		rendered := make([]string, 0, len(values))
		for v := range values {
			rendered = append(rendered, v)
		}
		sort.Strings(rendered)
		// Enumerate the actual values ONLY for small fixed sets (cat@<name>,
		// escape-kind@<return|store|async-arg>) where the closed set is itself
		// the decision vocabulary. For open sets — src@N (every source line),
		// chain-root@<fn>, sibling-callers@<…> — enumerating the scan's actual
		// values flattens hundreds of lines into a single legend line (the
		// 26 KB legend bloat that made shard 2 ~14% payload); those render as
		// the fixed <value> form and the candidate rows carry the real value.
		if len(rendered) > hintLegendMaxEnum {
			desc = strings.ReplaceAll(desc, "{value}", "<value>")
		} else if len(rendered) > 0 {
			desc = strings.ReplaceAll(desc, "{value}", "`"+strings.Join(rendered, "` | `")+"`")
		} else {
			desc = strings.ReplaceAll(desc, "{value}", "<value>")
		}
		lines = append(lines, fmt.Sprintf("- `%s` — %s", display, desc))
	}
	return lines
}

// RegisteredHintKeys returns the canonical keys (value-bearing keys keep
// their trailing "@"), for the protocol guard tests.
func RegisteredHintKeys() []string {
	keys := make([]string, 0, len(hintTokenRegistry))
	for _, spec := range hintTokenRegistry {
		keys = append(keys, spec.Key)
	}
	return keys
}

// hintLegendMaxEnum caps how many distinct values a value-bearing legend line
// enumerates before falling back to the <value> placeholder. Small closed sets
// (cat@<name>) stay enumerated so the classifier sees the decision vocabulary;
// open sets (src@N over every source line) render as the fixed form so the
// legend does not balloon with per-scan values.
const hintLegendMaxEnum = 5
