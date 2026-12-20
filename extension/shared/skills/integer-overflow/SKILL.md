---
name: integer-overflow
description: Classify integer overflow and unsigned underflow evidence from arithmetic used in sizes or call arguments. Maps to CWE-190.
license: MIT
compatibility: opencode,claude code,DSH
metadata:
  cwe: CWE-190
  severity: MEDIUM
  domain: semantic
---

## Integer Overflow Analysis (CWE-190)

### Evidence Pattern
An integer-overflow candidate has:
- **ARITH_OVERFLOW event**: An arithmetic operation (a + b, a * b) on size-typed values
- **Sink context**: The result flows into `malloc`, `calloc`, `realloc`, `memcpy`, `memset`
- **No overflow check**: No guard checking `a > SIZE_MAX - b` before the operation
- **Unsigned subtraction**: `a - b` uses unsigned operands, is passed to a function,
  and no `b <= a` invariant/guard proves the subtraction cannot underflow

The `category` field encodes the confidence tier the pipeline already computed:

| Category | Pattern | Static verdict |
|----------|---------|----------------|
| `definite_overflow` | pure-literal product that overflows a 32-bit `int` (e.g. `100000 * 100000`) | confirmed |
| `size_calc_overflow` | `malloc(n * m)` / `calloc(n, m)` with variable operands | suspected |
| `size_mul_const_overflow` | `malloc(n * K)`, n is a function parameter and `K >= 256` | suspected |
| `unsigned_sub_underflow` | unsigned `total - consumed` passed to an ordinary call | suspected |
| `integer_overflow` | wraparound inside a bounds check | possible |
| `shift_count_ub` | `x << 40` (count >= width) / `x << -1` (negative count) | confirmed |
| `shift_signed_overflow` | `1 << 31` (signed literal past its signed range) | confirmed |

`sizeof` products (`n * sizeof(T)`, `calloc(n, sizeof(T))`) are deliberately
suppressed: `sizeof` yields a 64-bit `size_t` on LP64, so the product cannot
overflow a 64-bit result. Do not expect a candidate for those shapes.

Evidence file fragments:
- **integer_overflow**: the site, with a category-shaped description (size calculation / unsigned subtraction underflow)
- **operand_influenced**: the left operand is caller/attacker-controlled (when proved)
- **call_sites**: the function's direct call sites — a caller-side guard before any of them can make the subtraction unreachable
- **call_path**: the function is reachable from an entry point

### Hint Tokens (Verdict Basis)

The `_index.md` `Hint` column for `unsigned_sub_underflow` carries the operand
provenance and guard fact the pipeline computed, so you can usually classify from
the row alone (no evidence-file open):

- `lhs@<kind>` / `rhs@<kind>` — the minuend / subtrahend origin:
  `param` (externally supplied), `local`, `global`, `deref` (`*p`),
  `subscript` (`a[i]`), `const`, `expr`.
- `rhs-influenced` — the subtrahend is caller/attacker-controlled. `rhs@param` or
  `rhs@local` + `rhs-influenced` means the subtracted-away amount can exceed the
  minuend → real underflow risk. `rhs@local` WITHOUT `rhs-influenced` is a bounded
  internal accumulator → usually false-positive.
- `sink@call_arg` / `sink@assign` — the subtraction flows into a call argument or
  is stored into a local.
- `callee@<file>:<line>` — the callee that PRODUCED the accumulator
  (`len += ase_sa_str_connect(...)`) is in-scan, and its body is embedded under
  `## Callee Definition`. Judge `total - len` from that body: does the callee cap
  its return / truncate its write, or can `len` grow past `total`? This is the
  decisive cross-function fact — **do not grep the repo for the callee**.
- `callers@<file:line, ...>` — the function's direct call sites. A caller-side
  precondition guard (`if (p->len > off) return;` before the call) can make the
  subtraction unreachable, and it is visible ONLY at these sites. **Enumerate
  EACH site and judge its guard before confirming** — do not judge the
  subtraction in isolation.
- `macro@<name>` — a project macro referenced by the candidate or its callee has
  its `#define` body embedded under `## Macro Definition` (e.g. `GET_STR_LEN`
  decides whether a `sprintf_s` return is a bounded length). Read the expansion;
  when the macro is external/unindexed, use `secguard def <NAME>` — never grep.
- `guard@none` — the pipeline found no same-function ordering guard (the tight
  `if (consumed <= total)` body guard and the `if (consumed > total) return;`
  entry guard are already suppressed). **Stop hunting for a guard.**

`guard@none` + `rhs@param`/`rhs-influenced` → the `total - consumed` input-validation
shape: confirm unless a cross-function invariant bounds `consumed <= total`.
`guard@none` + `rhs@local` (no `rhs-influenced`) → the `buf_len - length` accumulator
shape: the verdict rests on whether the accumulator is bounded by the callee's
truncation contract — read the embedded `## Callee Definition` (or, when the
producer is external, `secguard def <callee>`; batch a callee pair with
`secguard def A B`), plus the candidate file's
`## Code Context` (the WHOLE function span, signature → candidate, up to ~200
lines) and the `Signature`/`Source` columns. **Never run a whole-repo grep to find
the callee**: use `secguard def <name>`, which is an index lookup and returns the
body in one call.

The two GAP-06 shift categories carry their own dense facts (both are
**auto-confirmed**, so they never reach you for classification):

- `shift_count@<N>=width` — the shift count is provably at/above the operand
  width (or negative) → certain CWE-758 undefined behavior.
- `shift_base@signed-literal` — a signed integer literal left-shifted past its
  signed range (`1 << 31`) → certain CWE-190 signed overflow.
- `width@N` — the shifted operand's bit width AFTER C integer promotion, against
  which the count was compared. A narrow operand promotes to 32-bit `int`
  (`uint8_t x; x << 8` / `uint16_t x; x << 15` are well-defined widenings and are
  never reported; only a count at/above 32 is UB for them). An unsigned shift
  (`1u << 31`) or a wide type (`uint64_t x; x << 40`) is also well-defined; a
  variable count with no single-point proof is never reported.

### Protocol Questions (answer before confirming)

Before `confirmed` on any `unsigned_sub_underflow` / wraparound row, answer these
three — each backed by a `file:line` or the embedded `## Callee Definition` /
`## Macro Definition`. When the decisive fact is absent from the evidence AND the
source cannot be read within the source budget, output `needs_more_evidence`
(naming the missing fact), never `confirmed`:

1. **Caller guards (M3):** enumerate the direct call sites (`callers@`). For EACH
   site, does a caller-side precondition (`if (p->len > off) return;` before the
   call) make the underflow unreachable there? Confirm only when some call site
   reaches the subtraction unguarded with an attacker-reachable value.
2. **Validate-then-commit (M6):** where does the wrapped/overflowed value flow
   before it is committed or used? Is there a validation that rejects exactly the
   wrapped result (cite the reject-branch line)? A wraparound that a pre-commit
   consistency check provably rejects is not a defect.
3. **Accumulator bound (M8):** what are ALL increment sources of the accumulator
   operand? Does each source guarantee `value <= remaining capacity` by a cited
   API contract (e.g. a `*_truncated_s` truncating wrapper whose return is provably
   bounded)? Confirm only when some source is not so bounded and has no
   independent guard. Note `snprintf_s`/`vsnprintf_s` return the WOULD-HAVE-WRITTEN
   count (unbounded), so `off += snprintf_s(...)` does NOT bound `off`.

### Dangerous Patterns

| Pattern | Risk | Why |
|---------|------|-----|
| `malloc(count * elem_size)` | Overflow → small alloc | `count * elem_size` wraps to small value |
| `calloc(count, size)` | Overflow → small alloc | implicit `count * size` wraps |
| `char buf[n * m]` | Overflow → small stack array | VLA with wrapped size |
| `consume(total - consumed)` with unsigned operands | Underflow → huge wrapped value | a caller-controlled `consumed > total` wraps to near the type maximum |

### Safe Patterns (P0 Exclusion)

| Safe Pattern | Why Safe |
|---------------|----------|
| `malloc(sizeof(dst))` | Constant size, no arithmetic |
| `malloc(count * sizeof(type))` with checked `count` | Count validated before multiply |
| `if (a > SIZE_MAX - b) return NULL; total = a + b;` | Explicit overflow check |
| `__builtin_add_overflow(a, b, &result)` | Compiler-checked overflow |
| `if (consumed <= total) use(total - consumed);` | Explicit subtraction invariant |
| `if (total >= consumed) use(total - consumed);` | Mirrored safe subtraction guard |

### Evidence closure (read before any source read)

The candidate file already embeds the decisive cross-file facts the pipeline
resolved: an in-scan callee body under `## Callee Definition` when present (Hint
`callee@<file>:<line>` where emitted) and project macro bodies under
`## Macro Definition` when present (Hint `macro@<name>` where emitted). Read
those sections first — they are in-file and cost no lookup. Only a fact that is NOT embedded may be resolved with `secguard_def` /
`secguard def <symbol>` (batch related symbols); never grep the repository for a
definition, and never dismiss a macro/callee as "out of scan" before checking
the embedded section and the indexed lookup.

### Classification Rules

| Condition | Classification |
|-----------|---------------|
| Arithmetic on sizes + flows to malloc + no overflow check | **confirmed** |
| Arithmetic on sizes + flows to malloc + checked bounds | **false-positive** |
| Unsigned `total - consumed` passed to a call + no `consumed <= total` invariant | **confirmed** |
| Unsigned subtraction inside a proven `consumed <= total` guard | **false-positive** |
| `count * elem_size` with user-controlled `count`, no check | **confirmed** |
| Constant expression (no variables) | **false-positive** — an overflowing pure-literal product is `definite_overflow`, auto-confirmed and never reaches you |
| A size variable assigned a single small constant (`size_t n = 10; malloc(n * n)`) — the convergence range flow proves it bounded and suppresses it | **false-positive** |
| Arithmetic on `int` (signed) feeding malloc | **confirmed when it can wrap or go negative** — signed overflow is UB, and a negative `int` widened to `size_t` at the `malloc` call is the classic CWE-195 shape; **dismissed** only when the operands are provably bounded so the result cannot wrap or go negative |
| `size_mul_const_overflow` where the parameter is raw user input and `K >= 256` | **confirmed** |
| `size_mul_const_overflow` where the parameter is provably bounded to `< SIZE_MAX / K` by a guard | **false-positive** |

Note: `malloc(n + 1)` / `malloc(n - 1)` (null-terminator / off-by-one idioms) and
`malloc(n * K)` with a small `K < 256` (doubling, small magic numbers) are NOT
emitted — their overflow requires an operand within one bit of the type maximum,
which is implausible, so the detector no longer surfaces them.

### Fix Suggestions

Compose a structured, evidence-driven `fix_strategy` per confirmed finding — the
five subsections in `agent-body.md` → "Fix Strategy". Type-specific raw material:

- **Recommended fix** — Check before the arithmetic that feeds the sink:
  `if (count > SIZE_MAX / elem_size) return NULL;` (multiply), `if (a > SIZE_MAX -
  b)` (add), `if (consumed > total) return error;` (subtract); or use
  `__builtin_mul_overflow(count, elem_size, &total)` / a checked-allocation
  wrapper.
- **Required conditions** — The operands' true source ranges (attacker-controlled
  vs. bounded) must be known; use `size_t` for size math, and clamp `count` to a
  plausible maximum where the value is external. Do not cast to a wider type to
  hide the overflow, and do not truncate the result back to the original width.
- **Validation** — Confirm the checked value is what reaches the sink, normal
  in-range inputs are unchanged, and the re-scan no longer reports the location.

### Examples

```c
// CONFIRMED — n and m are attacker-controlled and the multiply is not guarded
size_t n = len_from_net(); size_t m = other_len(); char *p = malloc(n * m);

// DISMISSED — the overflow check dominates the multiply
if (n > SIZE_MAX / m) return; char *p = malloc(n * m);
```

### Severity Matrix

`status` and `severity` are independent: `status` = evidence verdict
(confirmed/dismissed), `severity` = impact (low/medium/high/critical).
`metadata.severity` is the type default, not a ceiling. The verdict is binary (confirmed/dismissed); dismissed → `low`.

| Shape | Severity |
|-------|----------|
| Overflow feeds an allocation/copy size with an attacker-controlled operand → undersized alloc → later heap overflow | CRITICAL |
| Overflow feeds malloc/memcpy size, bounded operand, no check | HIGH |
| Unsigned subtraction underflows and the wrapped value controls a call argument | MEDIUM |
| `possible` tier (unsigned wraparound inside a bounds check, not proven reachable) | MEDIUM (possible) |
| Signed `int` arithmetic feeding malloc (sign-conversion risk) | MEDIUM (dismissed) |
