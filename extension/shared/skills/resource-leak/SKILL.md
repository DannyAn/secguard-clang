---
name: resource-leak
description: Classify resource leak evidence — RESOURCE_ACQUIRE events where a file descriptor, socket, or handle is acquired but not released on all paths. Maps to CWE-404.
license: MIT
compatibility: opencode,claude code,DSH
metadata:
  cwe: CWE-404
  severity: MEDIUM
  domain: resource
---

## Resource Leak Analysis (CWE-404)

### Evidence Pattern
A resource-leak candidate has:
- **resource_acquire**: A file descriptor, socket, database handle, or lock is
  acquired — carries the acquire API (`via fopen`) when the call name resolved
- **definite** / **conditional**: the CFG reachability verdict — `definite` =
  the closed-world analysis found no MODELED release/escape/transfer on any
  path from the acquire to function exit (an unmodeled callee may still
  release or transfer the handle); `conditional` = released on some paths, or a
  lock/global/static handle that is deliberately held as a safe-hold — trace each
  error/early-return path for a missing close/release
- **call_path**: The function is reachable from an entry point

Released acquires never reach you: the pipeline's ReleaseFilter drops a
proved-released resource before a candidate is written. The detector marks the
seed event `definite=true` when the CFG proves no MODELED release is reachable
on any path. That is a closed-world conclusion, not a machine proof: the
leak-proof filter no longer auto-confirms a `definite` candidate — it stays
suspected and the AI judges it from the evidence, opening the Code Context
whenever `transfer-unknown@` names an unmodeled call that received the handle.

### Hint Tokens (Verdict Basis)

| Token | Meaning | Your action |
|-------|---------|-------------|
| `acquire@N` | the acquisition site line | where the ownership starts |
| `leak@definite` | the closed-world analysis found no MODELED release/escape/transfer on ANY path — an unmodeled callee may still release/transfer | NOT a machine proof: judge the `transfer-unknown@` calls before confirming |
| `leak@conditional` | a release channel exists but the CFG proved a leak path bypasses it, OR this is a safe-hold (lock acquire / global or static handle) that the detector refuses to mark definite | trace the error/early-return path against `free@N,M`; for a lock/global/static handle do not confirm from the absence of an in-function release |
| `transfer-unknown@<api>:<line>` | an UNMODELED call received the handle as an argument but is neither a recognized release nor a recognized transfer | it MAY take ownership — open the Code Context and judge that call's contract, never confirm from `leak@definite` alone |
| `escape@none` | no MODELED ownership-transfer channel exists in the function | NOT "proven no transfer" — an unmodeled callee may still take ownership (see `transfer-unknown@`) |
| `escape@return` | the handle is returned to the caller somewhere | the leak path must be a NON-returning path — find it |
| `escape@store` | the handle is stored into a non-local somewhere | the leak path must bypass that store — find it |
| `free@N,M` | the close/release sites that exist but do not cover the leak path | the ## Code Context window covers them |
| `free-mismatch@<api>` | a release exists but releases the WRONG family/object | the call does NOT release this handle — confirm the leak |
| `transfer-cond@<guard>` | an ownership transfer is CONDITIONAL (only on some branch) | the branch that skips the transfer is the leak path — judge whether that branch is reachable |
| `free-on-borrow@<api>` | the release targets a BORROWED/aliased handle | an invalid release of a handle owned elsewhere, NOT a leak — dismiss the leak |

The decisive split is the escape token plus the leak token:
`escape@none` + `leak@definite` with NO `transfer-unknown@` settles the row from
the Hint; `transfer-unknown@` (or any channel token alongside `leak@conditional`)
means you MUST open the Code Context — the pipeline could not see whether that
callee took ownership.

### Detection Signals
- `open()`, `fopen()`, `socket()`, `accept()`, `dup()`, `epoll_create()`, `eventfd()`, `signalfd()`, `timerfd()`, `mkstemp()` → resource acquired
- Lock/semaphore acquirers and initializers (`pthread_mutex_lock`, `pthread_rwlock_init`, `acquire(...)`) → resource acquired
- Out-parameter factories write the handle through an address-of argument (`sqlite3_open(path, &db)`, `fopen_s(&f, ...)`) → resource acquired
- Recognized releases: exact names `close`/`fclose`/`pclose`/`closedir`/`closesocket`/`close_range`/`munmap`/`pthread_join`/`thrd_join` and the mutex/rwlock/cond/sem destroy functions, plus wrapper names ending in `_close`/`_fclose`/`_munmap`/`_unlock`/`_release`/`_disconnect`/`_deinit` or containing `thread_join`/`mutex_destroy`/`sem_destroy`/`cond_destroy`/`rwlock_destroy`. Bare `release()`/`destroy()`/`disconnect()`/`join()`/`deinit()` are NOT recognized
- `connect()` is **not** an acquirer: it returns a status code, not a new handle
- Missing release in error-handling paths (early return, goto cleanup)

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
| Acquired + no MODELED release on any path AND no `transfer-unknown@` | **confirmed** — except a lock acquire or a global/static handle, which the detector keeps conditional as a safe-hold (a sibling unlock / process teardown may release it) |
| `transfer-unknown@<api>:<line>` present: an unmodeled call received the handle | open the Code Context (it covers those lines) and judge the callee's contract — a wrapper that closes/stores the handle → **false-positive**; a call that merely uses the handle without releasing it → **confirmed**. Never confirm from `leak@definite` alone when `transfer-unknown@` is present |
| Acquired + released on the success path only, leaked on an error return | **confirmed** (error path leak) |
| Released on all paths | **false-positive** |
| `goto cleanup` label releasing on all paths | **false-positive** |
| RAII pattern / destructor always called | **false-positive** |
| Ownership returned to the caller | **false-positive** (caller owns) |
| Process exits right after the acquire (the OS reclaims the resource) | **false-positive** |
| Whether a release happens elsewhere cannot be settled from this function | **dismissed** |

An **error-path leak is confirmed, not suspected**: the function demonstrably
returns with the handle still open and that error return is reachable, so the
defect is proved. This is the same defect shape the `memory-leak` skill
classifies as confirmed (`malloc` + `free` on the success path only); the two
must never disagree.

### Path-Sensitive Analysis
The key question: is there a path from the acquire to the function exit that does
NOT pass through a release?

```
fd = open(...);          // acquired on every path
if (fd < 0) return -1;   // acquire failed — no resource held, not a leak
ret = connect(...);
if (ret != 0) return -1; // ← LEAK: returns with fd still open  → confirmed
close(fd);               // release only on the success path
```

```
fd = open(...);
if (err) { close(fd); return -1; }   // ← SAFE: released before the error return
close(fd);
```

### Common False Positives
- `goto cleanup` patterns that close on all paths
- Wrapper classes with destructors (RAII)
- Resources passed to caller (ownership transfer)
- Process exit after acquire (OS cleans up)

### Fix Suggestions

Compose a structured, evidence-driven `fix_strategy` per confirmed finding — the
five subsections in `agent-body.md` → "Fix Strategy". Type-specific raw material:

- **Recommended fix** — Close the handle on every exit path
  (`if (ret != 0) { close(fd); return -1; }`), route every exit through one
  `goto cleanup`, or use the platform's RAII/cleanup attribute instead of a manual
  close.
- **Required conditions** — Establish the handle's ownership before changing the
  close: do not hand a raw handle to a callee whose ownership contract is unclear,
  and make sure the cleanup closes only what was actually acquired on that path.
- **Validation** — Confirm no early return/error path leaks the handle, the
  cleanup order stays correct, and the re-scan no longer reports the location.

### Severity Matrix

`status` and `severity` are independent: `status` = evidence verdict
(confirmed/dismissed), `severity` = impact (low/medium/high/critical).
`metadata.severity` is the type default, not a ceiling. The verdict is binary (confirmed/dismissed); dismissed → `low`.

| Shape | Lifetime / frequency | Severity |
|-------|---------------------|----------|
| One-shot handle acquire, low call frequency / short lifetime | Low | MEDIUM |
| Per-connection / per-request fd or socket leak in a long-lived service | High | HIGH |
| Unbounded fd/handle leak → fd exhaustion / DoS / service restart | Unbounded | CRITICAL |
| Release may happen in a callee (unsettled) | Unsettled | MEDIUM (dismissed; LOW if one-shot) |
