---
name: blocking-while-locked
description: Classify blocking-while-locked evidence — a blocking or long-running call (network/file I/O, process/thread/event wait) executed while a lock is definitely held. Maps to CWE-662.
license: MIT
compatibility: opencode,claude code,DSH
metadata:
  cwe: CWE-662
  severity: MEDIUM
  domain: security
---

## Blocking-While-Locked Analysis (CWE-662)

### Evidence Pattern
A blocking-while-locked candidate has:
- **blocking_call**: a blocking-capable call (`recv`, `read`, `system`, `pthread_join`, `poll`, …) reached while a lock is held
- **lock_site**: where the held lock was acquired
- **unlock_site**: where the held lock is released (when determinable)
- **call_path**: The function is reachable from an entry point

### Hint Tokens (Verdict Basis)

| Token | Meaning | Your action |
|-------|---------|-------------|
| `held-lock@<name>` | the lock DEFINITELY held on every path to the call | the critical-section owner whose waiting threads are stalled |
| `lock-line@N` | the held lock's acquisition line | the top of the critical section |
| `unlock-line@N` | the held lock's release line (absent when not determinable) | the bottom of the critical section; the blocking call sits inside it |
| `api@<name>` | the blocking-capable call | judge whether this call actually blocks at this site |
| `cat@<category>` / `blocking-reason@<category>` | `network_io` / `file_io` / `process_wait` / `thread_wait` / `sync_wait` / `event_wait` | the resource the call waits on — a signal, not proof of blocking |

The pipeline proves only the **lock-state** fact (the lock is held on every
path reaching the call). It does **not** prove the call blocks: that depends on
the socket's blocking mode / `MSG_DONTWAIT`, the fd/file type, timeout
arguments, and runtime context. Decide whether the call can really block or
run long in this context before confirming; the lock-state proof alone is
insufficient.

### Detection Logic
1. For each function, build the statement CFG and recognize lock/unlock/
   trylock primitives (pthread mutex/rwlock/spinlock, C11 mtx, critical-section
   wrappers, and pure lock/unlock wrapper functions)
2. Run a per-mutex must-hold analysis: a lock is "held" only when EVERY path
   from the function entry reaches the call without releasing it
3. Recognize blocking-capable calls by name (`recv`, `accept`, `read`, `write`,
   `system`, `pthread_join`, `poll`, `select`, `sleep`, …) and skip the explicit
   non-blocking forms (`MSG_DONTWAIT`, a zero timeout)
4. When a blocking-capable call is reached with a lock definitely held, emit
   `BLOCKING_WHILE_LOCKED` with the mutex, lock/unlock lines, and category
5. All categories are suspected — the detector never auto-confirms a blocking
   verdict from a name match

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
| the lock is held and the Code Context shows the call blocks unconditionally (a blocking socket `recv`/`read`, `pthread_join`, `system`, `waitpid`, `sleep` with no non-blocking/timeout escape), and the critical section is reachable from real code | **confirmed** |
| the socket/fd is set non-blocking, `MSG_DONTWAIT`/`O_NONBLOCK` is in force, or the call has a zero/trivial timeout that makes it effectively immediate | **false-positive** (the detector already skips the explicit `MSG_DONTWAIT` and zero-timeout forms) |
| the "call" is a macro or wrapper whose expansion does not actually block, or the fd is a regular file where read/write does not wait on a slow device | **dismissed** |
| the lock is not actually contended (a process-global singleton, an uncontended fast path) — a real lock but no practical stall | **dismissed** (severity LOW) |
| `pthread_cond_wait` (or a wrapper around it) is the call — it atomically releases the mutex while waiting, so it is not this defect | **false-positive** (the detector never emits it) |

### Common False Positives
- A socket opened with `O_NONBLOCK` / `SOCK_NONBLOCK`, or a `recv`/`send` with
  `MSG_DONTWAIT` (the detector skips the explicit flag; a flag set elsewhere is
  your judgment call)
- `read`/`write` on a regular file or an in-memory device, where the call does
  not block on a slow peer
- A poll/select/epoll_wait with a zero timeout (a pure poll, skipped by the
  detector)
- `pthread_cond_wait(&cond, &mutex)` — it releases the mutex while waiting and
  reacquires it before returning, so no thread is stalled on the mutex during
  the wait
- A finite non-zero timeout that is short enough in practice to be harmless
  (still a valid finding when the wait can be long — judge the bound)

### Fix Suggestions

Compose a structured, evidence-driven `fix_strategy` per confirmed finding — the
five subsections in `agent-body.md` → "Fix Strategy". Type-specific raw material:

- **Recommended fix** — Move the blocking call OUT of the critical section:
  snapshot the shared state under the lock, release it, perform the blocking
  operation on the snapshot, then reacquire the lock and re-validate the shared
  state before applying the result. For a wait on a condition, use
  `pthread_cond_wait` (which releases the mutex) instead of a plain
  sleep/poll inside the lock.
- **Required conditions** — Identify exactly which shared state the lock
  protects; only that state must be read/copied under the lock. Re-validation
  after reacquiring must guard against TOCTOU/state change between release and
  reacquire (re-check the version/condition the decision depended on).
- **Validation** — Re-scan: the location no longer reports; the refactor keeps
  the shared-state update atomic; no use-after-free / double-free / race was
  introduced by moving the access outside the lock.

### Examples

```c
// CONFIRMED — a blocking recv on the whole network path, mutex held
pthread_mutex_lock(&m);
recv(fd, buf, sizeof(buf), 0);
pthread_mutex_unlock(&m);

// DISMISSED — the recv is outside the critical section
pthread_mutex_lock(&m);
update_shared();
pthread_mutex_unlock(&m);
recv(fd, buf, sizeof(buf), 0);

// DISMISSED — cond_wait releases the mutex while waiting (not this defect)
pthread_mutex_lock(&m);
while (!ready) pthread_cond_wait(&c, &m);
pthread_mutex_unlock(&m);
```

### Severity Matrix

`status` (confirmed / dismissed) and `severity`
(low / medium / high / critical) are **two independent axes** — never collapse
them into one column. `status` is the *evidence verdict* ("is it real?"),
`severity` is the *impact* ("how bad if real?"). The front-matter
`metadata.severity` is the type's **default** for a typical confirmed finding,
not a ceiling: pick each finding's severity from the table below.

| Severity | Meaning |
|----------|---------|
| CRITICAL | Attacker-reachable code execution / memory corruption, full data or credential compromise, or a live hardcoded secret |
| HIGH     | A certain or realistically-reachable memory-corruption / crash / DoS / auth-bypass / secret-disclosure defect |
| MEDIUM   | A real defect with limited impact (bounded resource leak, non-sensitive info disclosure, edge-case-only trigger) |
| LOW      | Defense-in-depth only, harmless dead code, or a weak-evidence issue that is dismissed |

**Verdicts**: `confirmed` (proved defect) or `dismissed` (everything else —
false positive OR a candidate you could not settle after reading its source).
`dismissed` → `low`.

| Shape | Reachability / exposure | Severity |
|-------|------------------------|----------|
| a blocking socket I/O / join / system call inside a contended lock on an attacker-reachable path | remote input reaches the lock | HIGH |
| a bounded or local blocking call inside a lock (finite timeout, local device, internal thread) | bounded/local trigger | MEDIUM |
| unproved / weak-evidence lead (the call may not actually block) | origin unsettled | MEDIUM / LOW (dismissed) |
