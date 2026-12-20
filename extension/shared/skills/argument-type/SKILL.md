---
name: argument-type
description: Classify argument-type evidence — an explicit pointer cast passes an incompatible object type to a function parameter. Maps to CWE-686.
license: MIT
compatibility: opencode,claude code,DSH
metadata:
  cwe: CWE-686
  severity: MEDIUM
  domain: contract
---

## Function Argument Type Mismatch Analysis (CWE-686 / CERT EXP37-C)

`contract_kind: explicit` — the contract is the callee's declared parameter type.

### Evidence Pattern
An argument-type candidate has:
- **argument_type_mismatch**: A direct call passes an argument that is an
  **explicit cast to a pointer type**, where the cast's pointed-to object type
  is incompatible with the source object's type — e.g. `void f(uint *p); bool b;
  f((uint *)&b);` (the callee reads a 1-byte `bool` as a 4-byte `uint`). Names
  the parameter type (`uint *`), the argument's pre-cast pointer type (`bool *`),
  and the explicit cast target.
- **explicit_cast**: the cast expression at the call site.
- **call_path**: The function is reachable from an entry point.

The detector only emits **direct calls** with an **explicit pointer cast**, and
only numeric-object reinterpretations: the target provably reads more bytes than
the source object holds (bool→uint, uint32→uint64) or changes the representation
kind (int↔float). It does **not** flag `void *`, char/byte casts, identical
types, or same-size integer reinterpretation — those are legal C boundaries.

### Hint Tokens (Verdict Basis)

| Token | Meaning | Your action |
|-------|---------|-------------|
| `expected@<type>` | the callee's declared parameter type | the contract the caller must meet |
| `actual@<type>` | the argument's actual pointer type before any cast | the fact being judged |
| `cast@<type>` | an explicit cast bridges the mismatch | judge whether it is an intentional ABI/opaque boundary or a papered-over reinterpretation |

The detector has already filtered `void *`/byte targets, identical/same-size
integer types, and unresolved/aggregate casts, so a row that reaches you is a
genuine over-read or representation-kind change. The type triple is the verdict
basis: `expected@` (the declared contract), `actual@` (the object actually
passed), and `cast@` (the bridging cast).

### Detection Logic
1. Resolve the callee of a direct call and its parameter type spellings
   (cross-file, from definitions and prototypes).
2. For each argument that is an explicit cast to a pointer type, extract the
   cast target pointed-to type and the source object's type (`&x` → x's type;
   a pointer variable → its pointed-to type).
3. Filter legal conversions: identical, `void *`, byte (`char`) target,
   same-size integer, target-not-wider.
4. Emit `ARGUMENT_TYPE_MISMATCH` with `category: argument_type_mismatch` when
   the target provably reads more bytes than the source object, or the
   representation kind differs.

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
| `f((uint *)&bool_flag)` — the callee can read/write a `bool` object through a `uint *`; object size 1 vs 4 | **confirmed** when the callee actually accesses through the pointer AND the reachable extent exceeds the source object; a bool field inside a larger struct whose padding absorbs the extra bytes is **false-positive** |
| `f((uint64_t *)&uint32_val)` — reads 8 bytes from a 4-byte object | **confirmed** (over-read) |
| `f((float *)&int_val)` / `f((int *)&float_val)` — representation kind differs | **confirmed** when the pun'd value feeds a bounds check / size (so the corruption is security-relevant); a local/defensive path is **false-positive** |
| The cast target is `void *` or a byte type (`char *`, `unsigned char *`) | **false-positive** (legal boundary) |
| The pointed-to types are identical, or same-size integers (`int`↔`unsigned`) | **false-positive** (benign reinterpretation) |
| The cast is part of a documented ABI/opaque-handle pattern (`(T*)&payload`, serializer) | **false-positive** (intentional boundary) |
| An indirect call / function pointer / aggregate (`struct A`↔`struct B`) cast | **dismissed** (out of phase-1 scope — low evidence) |

### Common False Positives
- `void *` / `char *` byte access (`(char *)&x`, memcpy-style, serialization)
- Same-size integer reinterpretation (`int` ↔ `unsigned int`, `uint32_t` ↔ `int`)
- Opaque-handle / ABI-compat casts where the object is intentionally accessed
  through a different-but-compatible type
- Casts whose source is an opaque pointer or a function-call result the detector
  could not resolve (it skips those)

### Fix Suggestions

Compose a structured, evidence-driven `fix_strategy` per confirmed finding — the
five subsections in `agent-body.md` → "Fix Strategy". Type-specific raw material:

- **Recommended fix** — Make the object's declared type match the parameter (or
  widen it, `uint32_t x` → `uint64_t x`) so the callee reads no more than the
  object holds; switch the parameter to `void *`/a byte type when the callee is a
  generic consumer; remove the cast and correct the declared type when the cast
  itself is the reinterpretation.
- **Required conditions** — The callee's real read/write width (its definition or
  call contract) must be known before widening; confirm it rather than guessing.
  Do not silence the finding by casting to `void *` when the callee still reads
  the concrete type.
- **Validation** — Re-run the scan and confirm the location no longer reports;
  verify every call site passes an object the callee's reads fit within.

### Examples

```c
// CONFIRMED — bool (1 byte) read/written through uint* (4 bytes) over-reads the object
bool flag; f((unsigned int *)&flag);

// DISMISSED — same-size int<->unsigned reinterpretation, no width change
int x; f((unsigned int *)&x);
```

### Severity Matrix

`status` and `severity` are independent: `status` = evidence verdict
(confirmed/dismissed), `severity` = impact (low/medium/high/critical).
`metadata.severity` is the type default, not a ceiling. The verdict is binary
(confirmed/dismissed); dismissed → `low`.

| Shape | Severity |
|-------|----------|
| Target reads more bytes than the source object (bool→uint, uint32→uint64) on an attacker-influenced value | HIGH |
| Representation-kind change (int↔float) that corrupts a value used in a bounds check or size | MEDIUM |
| Incompatible cast on a local, non-reachable or defensive path | LOW (dismissed) |
