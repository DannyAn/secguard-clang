---
name: dangerous-function
description: Classify dangerous-function evidence — a call to a banned libc/runtime function or a non-safe API that must be replaced (CWE-676).
license: MIT
compatibility: opencode,claude code,DSH
metadata:
  cwe: CWE-676
  severity: MEDIUM
  domain: security
---

## Dangerous Function Analysis (CWE-676)

### Evidence Pattern
A dangerous-function candidate has:
- **dangerous_function**: the banned call with its `category` (see the category table below)
- The event's `variable` is the banned function called (`memcpy`, `strcpy`, `exit`, `atoi`, ...)
- The event's `replacement` is the mandated safer API (best-effort)
- **call_path**: The containing function is reachable from an entry point

### Hint Tokens (Verdict Basis)

| Token | Meaning | Your action |
|-------|---------|-------------|
| `api@<fn>` | the banned function actually called | verify the Source really calls `<fn>`; a declaration/comment/`#define`/safe replacement is dismissed |
| `size@<expr>` | the size argument of a bounded-memory call (`memcpy`/`memmove`/`memset`) | judge bounded vs the destination capacity |
| `size-kind@<const\|var>` | const = compile-time size (usually safe, dismiss unless it provably exceeds the destination); var = the size must be checked against capacity | read the ±20 Code Context for the guard; do not read the whole file |
| `policy@<category>` | the banned-function category (`process_exit` is the policy-flagged category; `assert_usage` still needs intent judgment; there is no `banned_function` category) | the verdict is policy-driven for `process_exit`, not a memory-safety proof |

### Detection Logic
1. Find every call to a function in the ban table
2. The table = a built-in layered set (below), PLUS the project's
   `secguard.toml` `[banned_functions]` `names` (category `config_banned`)
3. Emit `DANGEROUS_FUNCTION` for each call site, tagged with its category
4. `exit` / `_exit` / `ExitProcess` are only reported OUTSIDE the program entry
   point (main/wmain/WinMain/wWinMain); `pthread_exit` / `ExitThread` are
   reported at every call site (a thread-start-routine exit is still a policy hit)
5. `inet_addr` with a compile-time-constant argument is suppressed (no
   injection / INADDR_NONE confusion without a runtime-controlled value)

### Categories

| Category | Banned functions | Replacement |
|----------|------------------|-------------|
| `process_exit` | `exit`, `_exit`, `ExitProcess` (non-entry only); `pthread_exit`, `ExitThread` (reported at every call site); `atexit`, `abort` | return / graceful shutdown / explicit release |
| `stack_allocation` | `alloca` | `malloc`/`free` or a fixed-size buffer |
| `nonlocal_jump` | `setjmp`, `longjmp` | return-value error propagation |
| `unsafe_memory` | `memcpy`, `wmemcpy`, `memmove`, `wmemmove`, `memset` | `memcpy_s`, `memmove_s`, `memset_s`, ... |
| `unsafe_string` | `strcpy`, `wcscpy`, `strcat`, `wcscat` (the BOUNDED `strncpy`/`wcsncpy`/`strncat`/`wcsncat` are NOT banned) | `strcpy_s`, `strcat_s`, ... |
| `unsafe_format` | `sprintf`, `swprintf`, `vsprintf`, `vswprintf` (the BOUNDED `snprintf`/`vsnprintf` are NOT banned) | `sprintf_s`, `vsprintf_s`, ... |
| `unsafe_scan` | `scanf`, `wscanf`, `vscanf`, `vwscanf`, `fscanf`, `fwscanf`, `vfscanf`, `vfwscanf`, `sscanf`, `swscanf`, `vsscanf`, `vswscanf`, `gets` | the `_s` variants (`scanf_s`, `sscanf_s`, ...) / `fgets` |
| `unchecked_conversion` | `atoi`, `atol`, `atoll`, `atof` | `strtol`, `strtoll`, `strtod` (check errno + endptr) |
| `unsafe_alloc` | `realloc` | `malloc` + copy + `free` (project policy) |
| `assert_usage` | `assert` | validate caller input and return an error |
| `insecure_temp` | `mktemp`, `tmpnam`, `tmpnam_r` | `mkstemp` |
| `obsolete_api` | `gethostbyname`, `gethostbyaddr` | `getaddrinfo`, `getnameinfo` |
| `obsolete_api_conditional` | `inet_addr` | `inet_pton` |
| `config_banned` | project names from `[banned_functions]` | project-defined |

> **Policy vs vulnerability.** The `unsafe_format` ban covers the UNBOUNDED
> `sprintf`/`swprintf`/`vsprintf`/`vswprintf`; a bounded `snprintf(buf,
> sizeof(buf), ...)` is NOT banned (it is the safe replacement). These policy
> findings intentionally OVERLAP buffer-overflow / injection / format-string:
> those answer "does THIS call overflow/inject", this type answers "is a
> non-`_s` API used at all". Do not report a policy ban as a memory-corruption
> defect, and do not use it to contradict a format-string dismissal (a literal
> format is still safe from CWE-134).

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

The pipeline emits every non-exempt call as `suspected` (a policy prior, NOT a
final verdict); you judge each row to a binary confirmed/dismissed verdict.

| Condition | Classification |
|-----------|---------------|
| A call to a banned function (any category) | **judge** — the pipeline no longer auto-confirms; you judge the CONTEXT from the hint + Code Context (see below) |
| `api@<fn>` where the function is UNBOUNDED (`strcpy`/`strcat`/`sprintf`/`vsprintf`/`gets`/`scanf`) | **confirmed** — no size argument, the function is dangerous by construction (unless the Source/Code Context shows a fixed, safe destination) |
| `api@memcpy`/`memmove`/`memset` + `size-kind@const` | **dismiss** — a compile-time-constant size is bounded; only confirm when the constant provably exceeds the destination |
| `api@memcpy`/`memmove`/`memset` + `size-kind@var` | **judge** the bound: read the embedded Code Context ±20 lines for the guard (`if (n > cap) return;`); confirm when the size is caller-controlled and unguarded, dismiss when guarded or the destination is clearly larger |
| A call to `assert` (`assert_usage`) | **judge** — the detector emits only asserts that directly check a caller parameter; decide whether that assert is the caller-input validation (a defect because asserts compile out under `NDEBUG`) or a redundant sanity check backed by a runtime guard |
| `policy@process_exit` (`abort` / `exit` / `_exit` non-entry; thread exit at any site) | **judge** — a coding-policy violation, not an exploitable security defect (issue #263): confirm at LOW when the guideline genuinely bans the call, dismiss when the context is the intended control flow (a fail-stop invariant branch the detector could not name-match); never HIGH |
| A call to `inet_addr` (`obsolete_api_conditional`) | **judge** — its risk is conditional on the argument's provenance and the `INADDR_NONE` check: `dismiss` when the argument is not caller-controlled (an internal config field, an already-parsed protocol value, a constant) or when the result is tested against `INADDR_NONE` / `(in_addr_t)-1`; `confirm` when a caller-supplied string is converted and the sentinel is not checked |
| `exit`/`_exit`/`ExitProcess` inside the entry point | **false-positive** (the detector never emits it) — thread-exit APIs are emitted at every call site and judged above |
| `inet_addr(<constant>)` | **false-positive** (the detector never emits it) |
| A call to a function NOT in the ban table | **false-positive** (the detector never emits it) |

The banned MEMORY functions (clauses below) are the exception: the project
security guideline allows them when no externally controlled data is involved
and the operation is provably local, so the DETECTOR does not emit them at all —

1. initializing a fixed-length array or struct (`memset(buf, 0, sizeof(buf))`,
   `memset(&s, 0, sizeof(s))`);
2. initializing caller memory when the function takes the pointer AND its size
   (`void init(void *p, size_t n) { memset(p, 0, n); }`);
3. initializing right after a heap allocation (`p = malloc(n); memset(p, 0, n)`
   — the size must be the pointee's `sizeof` or the allocation's own size
   expression, and the allocation must be the variable's last write before the
   call);
4. a copy sized from the SOURCE (`memcpy(dst, src, sizeof(*src))`,
   `memcpy(dst, src, strlen(src))` / `strlen(src) + 1`);
5. a copy whose source is static string data (`strcpy(dst, "abc")`,
   `strcat(dst, SOME_STRING_MACRO)`, `memcpy(dst, "abc", sizeof("abc"))`).

Clause 5's destination must still have room — that is the programmer's check,
and the buffer-overflow / out-of-bounds detectors independently report a
destination that is too small. Anything OUTSIDE these shapes (a literal size
that is not the object's `sizeof`, a copy size taken from an unrelated
parameter, a non-static source) stays a policy finding:

| Shape | Verdict |
|---|---|
| `memset(buf, 0, 64)` on `char buf[16]` | **confirmed** (size is not the object's extent; the overflow is reported separately) |
| `memcpy(dst, src, n)` with an unrelated, caller-controlled `n` | **confirmed** (size-kind@var + unguarded) |
| `memcpy(dst, src, n)` with `n` guarded (`if (n <= sizeof dst)`) | **dismiss** (the Code Context shows the guard) |
| `strcpy(dst, src)` with a non-static source | **confirmed** |

The table is a context policy, not a blind name ban: the pipeline emits every
non-exempt call as **suspected** and the hint (`api@` + `size@` + `size-kind@`)
carries the decisive context, so you judge from the row + embedded Code Context
instead of reading the whole file. UNBOUNDED functions are dangerous by
construction; BOUNDED ones are safe when their size is a constant or guarded.
These policy findings intentionally OVERLAP the context-sensitive
`buffer-overflow` / `injection` /
`format-string` detectors: those answer "does THIS call overflow / inject",
while this type answers "is a non-`_s` API used at all". Both are reported.

### Common False Positives
- A codebase that deliberately vendors a banned function (a compatibility
  `free`-wrapper, a project-local `memcpy`) is an intentional policy exception
  to review.
- The deprecated BSD trio (`bzero`, `bcopy`, `bcmp`) is **not** in the default
  table: it has no `_s` counterpart and a project's own banned-function guideline
  routinely omits it, so the tool must not assert that policy. A project that
  bans them adds `[banned_functions] names`, and any project can drop a built-in
  its guideline does not list via `[banned_functions] exclude`.
- Internal-invariant `assert` calls (`assert(state == RUNNING)`) are suppressed
  by the detector; an emitted `assert_usage` row already directly checks a
  caller parameter — judge whether that check is sufficient, not whether it is an
  internal invariant.
- A project that standardizes on the plain functions and provides no `_s` runtime
  may treat the `unsafe_*` categories as informational; disable the type or trim
  `[banned_functions]` at scan time.

### Fix Suggestions

Compose a structured, evidence-driven `fix_strategy` per confirmed finding — the
five subsections in `agent-body.md` → "Fix Strategy". Type-specific raw material:

- **Recommended fix** — Replace the banned call with the safe equivalent the
  finding names: `gets` → `fgets(buf, sizeof(buf), stdin)`; `mktemp`/`tmpnam` →
  `mkstemp`; `gethostbyname` → `getaddrinfo`; `inet_addr` → `inet_pton`;
  `strcpy`/`strcat`/`sprintf`/`scanf` → their `_s` bounded forms; `atoi` →
  `strtol`; `alloca` → `malloc`/`free`; `exit`/`abort` (outside main) → return an
  error; `setjmp`/`longjmp` → return-value propagation.
- **Required conditions** — The replacement's extra arguments (destination size,
  buffer count, base pointer) must be the object's real capacity, not a guess;
  confirm the caller's size is obtainable before writing the fix. Do not swap in an
  `_s` form whose bounds you cannot express, and do not keep the banned call behind
  a `(void)` cast.
- **Validation** — Re-run the scan and confirm the location no longer reports;
  verify the replacement preserves behavior on the success and error paths.

### Examples

```c
// CONFIRMED — unbounded strcpy: dangerous by construction (policy finding)
strcpy(dst, user);

// DISMISSED — bounded memcpy with a compile-time size
memcpy(dst, src, sizeof dst);
```

### Severity Matrix

`status` and `severity` are independent: `status` = evidence verdict
(confirmed/dismissed), `severity` = impact (low/medium/high/critical).
`metadata.severity` is the type default, not a ceiling. The verdict is binary
(confirmed/dismissed); dismissed → `low`.

`process_exit` rows are POLICY findings (issue #263): the call is real but is
a coding-guideline violation, not an exploitable security defect — a confirmed
policy violation is LOW, never HIGH. Fail-stop aborts (an invariant-check
branch in a `*_free`/`*_destroy`/... helper) are suppressed at the detector
and never reach this matrix.

| Category | Severity |
|----------|----------|
| `process_exit` (`abort` / non-entry `exit` / `_exit` / thread exit) | LOW |
| `stack_allocation` (`alloca`) | HIGH |
| `insecure_temp` (`mktemp` / `tmpnam`) | HIGH |
| `nonlocal_jump` (`setjmp` / `longjmp`) | MEDIUM |
| `unsafe_alloc` (`realloc`) | MEDIUM |
| `obsolete_api` (`gethostbyname`, `gethostbyaddr`) | MEDIUM |
| `obsolete_api_conditional` (`inet_addr`) | LOW |
| `unsafe_memory` / `unsafe_string` / `unsafe_format` / `unsafe_scan` | MEDIUM |
| `unchecked_conversion` (`atoi`, ...) | LOW |
| `assert_usage` (`assert`) | LOW |
| `config_banned` | MEDIUM |
