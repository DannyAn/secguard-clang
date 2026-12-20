---
name: path-traversal
description: Classify path-traversal evidence — a filesystem sink receiving a non-literal path argument. Maps to CWE-22.
license: MIT
compatibility: opencode,claude code,DSH
metadata:
  cwe: CWE-22
  severity: HIGH
  domain: security
---

## Path Traversal Analysis (CWE-22)

**What this is:** a filesystem call (`fopen`/`open`/`openat`/`opendir`/
`unlink`/`remove`/`rename`) receives a path that is **not a fixed string
literal**. If an attacker can control that path, they can use `../` to escape
the intended directory and read / overwrite / delete an arbitrary file.

### Evidence Pattern
A path-traversal candidate has:
- **path_traversal**: a filesystem sink whose path argument is not a string literal
- **permission_setting**: a chmod/fchmod whose mode is other-writable (world_writable_file / world_writable_var — CWE-732, NOT a `../` traversal)
- **path_arg**: the path argument expression of the sink call
- **call_path**: the function is reachable from an entry point
- **taint_source** (when the pipeline proved it): a user-controlled value
  (getenv / argv / recv / scanf / fgets …) reaches the path argument
- **callsite_census** (when the path argument is a function parameter): the
  in-tree call-site argument census for that parameter — `all-literal`/`all-constant`
  means every caller passes a compile-time constant or an internally-built runtime buffer
- **callsite_list** (when the argument is a function parameter): the concrete
  in-tree call sites (`literal`/`variable`/`tainted` @ file:line, bounded) — the
  non-constant callers to inspect, no grep needed

The **`constant_path_proof`** pipeline stage drops a path-traversal candidate
whose path argument resolves to a compile-time constant on EVERY in-tree call
path — even when the call-site census reports `N:M-var` because every caller
passes a local buffer: the buffer is traced through its writes (including a
path-building helper's output parameter and a local pointer alias) and, if every
write is a literal / string macro / constant-returning helper result / numeric
internal value (`time()`, a counter formatted with `%u`), the candidate never
reaches you. A candidate you receive therefore has at least one
provably-unresolved component (user input, an unknown external call, an
out-of-tree writer, or an external-ABI parameter with no in-tree caller).

### Hint Tokens (Verdict Basis)

| Token | Meaning | Your action |
|-------|---------|-------------|
| `path-arg@<expr>` | the path argument expression — the traversal root | judge whether a caller can inject `../` segments; pair with `callsites@` when the argument is a parameter |
| `callsites@<census>` | the in-tree call-site census for the path parameter | `N:all-literal` = every in-tree caller passes a compile-time constant → **dismissed**; `N:all-constant` = every caller passes a constant or an internally-built runtime buffer (fixed snprintf format, integer conversions only) → **dismissed**; `N:K-literal,J-var` = the var/tainted callers are where attacker input could enter → inspect those callers before confirming; token absent = no in-tree call site binds the parameter (an external TU may call it) |
| `mode@<octal>` | permission_setting (CWE-732): the chmod/fchmod mode argument | the pipeline proved its other-write bit (0o002) is set |
| `path@<literal\|var>` | permission_setting: the chmod path shape | `literal` (non-temp fixed path) → **confirmed**; `var` (variable path/fd) → suspected (umask filtering cannot be proven) |

`path-arg@` names the argument the traversal rides on; `tainted` alongside
it means the segments come from outside — confirm unless a sanitizer is
visible in the Code Context. The `mode@`+`path@` pair is the separate
`permission_setting` category (CWE-732), judged independently of `path-arg@`.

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
| `fopen(user_input, "r")` where a taint source reaches the path | **confirmed** |
| `fopen(path, ...)` — path is a parameter, `callsites@` shows a non-constant caller | **confirmed** (attacker-reachable via that caller) |
| `fopen(path, ...)` — path is a parameter, `callsites@N:all-literal` or `N:all-constant` | **dismissed** (every in-tree caller passes a compile-time constant or an internally-built fixed buffer) |
| `fopen(path, ...)` — path is a parameter with no provable tainted caller and no census | **dismissed** — reaching a path parameter does not prove the content can contain `../`; without a proven taint source (`taint_source` fragment) or a non-constant in-tree caller (`callsites@`), the traversal is unproven and the candidate is a precision false positive |
| `fopen("/etc/config", "r")` — literal or compile-time-constant path | **false-positive** (safe) |
| `fopen(path, ...)` — parameter whose in-tree callers pass a one-off buffer built from a fixed directory + constant name | **false-positive** (the `constant_path_proof` stage drops these; a survivor has a non-constant component) |
| `fopen(path, ...)` — the caller validates only a suffix/extension (`.pdf`, `.csv`) without rejecting `..` or a leading `/` | **not sanitized** — `<dir>/../../etc/passwd.pdf` still escapes, so treat an attacker-reachable path as **confirmed** |
| `chmod("/etc/app.conf", 0666)` — `mode@` other-write on a non-temp `path@literal` | **confirmed** (CWE-732 world-writable file) |
| `chmod(path_var, 0666)` / `fchmod(fd, 0666)` — `mode@` other-write on `path@var` | **dismissed** unless you can prove the path is a non-temp fixed location (umask filtering is unprovable) |
| `chmod("/tmp/x", 0666)` — a temp-prefixed literal path | **false-positive** (the detector never emits it) |

The **confirmed** verdict applies when the pipeline proved a taint source
(`taint_source` evidence fragment) or when `callsites@` names a non-constant
caller. A parameter with no proven taint and no census is **dismissed** —
the census measures who passes what, never whether the value is trusted,
and an exported ABI boundary alone does not prove attacker-controlled content.

A **weak filter does not make a candidate safe**. A suffix/extension check
(`strstr(file_name, ".pdf")`, `strcmp(ext, ".csv") == 0`) or a bare
`strstr(path, "..") == NULL` test that is not paired with a `realpath`/prefix
containment check is frequently the only guard before the sink: an
attacker-controlled `<fixed_dir>/../../etc/target.pdf` still passes it, so such
a chain is a real finding, not a false positive.

The census `var` class does not mean "attacker reachable": the pipeline's
`constant_path_proof` stage removes the callers whose `var` is a buffer built
only from compile-time constants, so a survivor's non-constant component is the
one to inspect.

### Common False Positives
- Literal or compile-time-constant paths (config file paths, fixed install locations)
- A path parameter that is always called with a trusted constant or an internally-built fixed buffer — the `callsites@N:all-literal` / `N:all-constant` census settles this from the row (the pipeline drops these before they reach you; if one slips through with the census, dismiss it)
- A path parameter whose every in-tree caller passes a local buffer assembled from a fixed directory and a constant name (often via a path-building helper) — the `constant_path_proof` stage drops these before they reach you
- A path segment derived from `basename(p)` / `strrchr(p, '/')` — the result cannot contain a directory component, so it cannot carry `../`
- A `chmod` on a `/tmp`/`/var/tmp`/`/dev/shm` path — a temp file's permissions are not a meaningful privilege-setting defect (the detector suppresses it)
- A `chmod` mode that is not other-writable (`0644`, `0600`) — the detector only reports the other-write bit (0o002), never world-readable (0o004)

### Fix Suggestions

Compose a structured, evidence-driven `fix_strategy` per confirmed finding — the
five subsections in `agent-body.md` → "Fix Strategy". Type-specific raw material:

- **Recommended fix** — Reject `..`/absolute paths, then resolve and verify the
  result stays inside the allowed base directory (note the `/` boundary — a bare
  prefix compare accepts `/srv/baseevil` for `BASE_DIR=/srv/base`):

  ```c
  if (path[0] == '/' || strstr(path, "..") != NULL) return -1;
  char safe[PATH_MAX];
  snprintf(safe, sizeof(safe), "%s/%s", BASE_DIR, path);
  char resolved[PATH_MAX];
  if (realpath(safe, resolved) == NULL) return -1;
  size_t base_len = strlen(BASE_DIR);
  if (strncmp(resolved, BASE_DIR, base_len) != 0 ||
      (resolved[base_len] != '\0' && resolved[base_len] != '/')) return -1;
  FILE *f = fopen(resolved, "r");
  ```

  For write/delete sinks (`unlink`/`rename`/`chmod`), `realpath` fails on a
  not-yet-created target: anchor the directory instead and use
  `openat(dfd, path, O_NOFOLLOW)` with `dfd = open(BASE_DIR, O_DIRECTORY)`.
- **Required conditions** — `BASE_DIR` must be a trusted, fixed directory the
  attacker cannot control; confirm the sink's input is the canonicalized path, not
  the raw one. Do not rely on a bare string-prefix compare, and do not skip the
  `..`/absolute check.
- **Validation** — Confirm `../` and absolute inputs are rejected or confined to
  `BASE_DIR`, symlinks cannot escape via `O_NOFOLLOW`, and the re-scan no longer
  reports the location.

### Severity Matrix

`status` and `severity` are independent: `status` = evidence verdict
(confirmed/dismissed), `severity` = impact (low/medium/high/critical).
`metadata.severity` is the type default, not a ceiling. The verdict is binary (confirmed/dismissed); dismissed → `low`.

| Shape | Severity |
|-------|----------|
| Tainted path reaches a write/delete sink (`unlink`/`remove`/`rename`) | CRITICAL |
| Tainted path reaches a read sink (`fopen`/`open`/`opendir`) | HIGH |
| Path parameter with no provable tainted caller | MEDIUM (dismissed) |
