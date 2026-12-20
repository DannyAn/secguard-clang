---
name: double-free
description: Classify double-free evidence — same variable freed twice. Maps to CWE-415.
license: MIT
compatibility: opencode,claude code,DSH
metadata:
  cwe: CWE-415
  severity: CRITICAL
  domain: memory
---

## Double-Free Analysis (CWE-415)

### Evidence Pattern
A double-free candidate has:
- **double_free**: the same object is released twice — either passed to `free()` two or more times in one function, or released by a helper and then freed again through the global slot that still holds it
- **first_free** / **second_free**: the first and second `free()`/release lines (for a global-slot case the first line is the release-helper call in the caller and `victims` names the stored objects)
- **may_free**: the first release is CONDITIONAL — the release helper frees only when its own condition holds (`if (ref_count <= 0) free(p)`). The candidate is a possible double free, never a must-proof.
- **call_path**: The function is reachable from an entry point

### Hint Tokens (Verdict Basis)

| Token | Meaning | Your action |
|-------|---------|-------------|
| `free@N,M` | the two free-site lines | the ## Code Context window covers both |
| `may-free` | the first release is conditional (a helper frees only on some paths) | the double free is possible, not must-proven |
| `cond@<helper>` | the helper performing the first release — it is conditional only when `may-free` is also present | its body decides whether the release runs on all paths or only some |
| `cross-function` | the two free sites are in different functions through a return-dangling alias | judge whether they are the same object; do not dismiss solely because the functions differ |
| `second-callee@<file>:<line>` | the SECOND release helper's definition — its body is embedded under `## Second Callee Definition` | judge whether BOTH frees can execute on one path from the two bodies |

Two unconditional `free@N,M` sites on the same object are confirmed from
the Hint **only when no reassignment / null-out sits between them** — the Hint
carries the two lines but NOT the statements between them, so open the Code
Context to rule out `p = malloc(...)` / `p = NULL` before confirming.
`may-free` + `cond@<helper>` shifts the proof to the helper's condition —
reachable-both-times means confirmed.

### Detection Logic
1. Find all frees in a function — `free(ptr)`, `free(p->field)` (field free), `free(arr[0])` / `free(arr[i])` (subscript free), and a freeing function-like macro (`#define my_free(p) free(p)`).
2. Group by variable name, and by field for field frees (so `free(p->msg)` twice is a double-free of `p->msg`, but `free(p->msg)` then `free(p->mode)` is two different objects).
3. If a variable (or field) appears in 2+ frees, emit DOUBLE_FREE for each subsequent free.
4. **Interprocedural global slot**: a function that frees a global array element (`free(g_items[i])`) has a release-effect summary for that global; a caller that stored an object into the slot and already released it via a release helper gets a second-free event at the cleanup CALL SITE. When the release helper frees the object only on some paths, the event carries `may_free`.
5. **Cross-function dangling return**: the same canonical object freed in two functions through a return-dangling alias produces a `cross_function: true` candidate. The two free sites can be in DIFFERENT functions; judge the alias and the two release paths, not the function boundary.
6. A macro that also nulls its argument (`SAFE_FREE(p)`) is NOT a double-free source — after it the pointer is NULL, so a later `free(p)` is `free(NULL)`, a no-op.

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
| Same variable freed twice unconditionally | **confirmed** |
| Freed in different branches of same if/else | **false-positive** (mutually exclusive) |
| Freed twice but reassigned between frees | **false-positive** |
| Same object released by a helper, then freed again through the global slot that still holds it (both releases run on one path) | **confirmed** |
| Same as above but `may_free` is set (the helper frees only on some paths) | **confirmed only if the two releases can both run on one path; otherwise dismissed** — the candidate is a possible, not a proved, double free |
| Two independent frees of unrelated objects in DIFFERENT functions with no shared alias/dangling-return link | **false-positive** (different objects) |
| Same canonical object freed in two functions through a return-dangling alias (`cross_function: true`) | **confirmed** when the alias identifies the same object and both releases can run on one path; do not dismiss solely because the frees are in different functions |

### Ownership-transfer APIs

A pointer passed to an ownership-transfer call (`xmlDocSetRootElement`,
`xmlAddChild`, `cJSON_AddItemToArray`, `cJSON_AddItemToObject`) is owned by the
parent container afterward — `xmlFreeDoc(doc)` / `cJSON_Delete(root)` releases
it. A later `xmlFreeNode(root)` / `free(item)` on the same object is a
double-free. `cJSON_AddItemReferenceToArray` / `cJSON_AddItemReferenceToObject`
do NOT transfer ownership — the caller still owns the item and must free it.

### Common False Positives
- `if (a) free(ptr); ... if (!a) free(ptr);` — mutually exclusive conditions
- `free(ptr); ptr = malloc(...); ... free(ptr);` — re-allocated between frees
- `free(ptr); ptr = NULL; ... free(ptr);` — free(NULL) is a no-op
- A cleanup routine that frees every global slot, called BEFORE a release helper (nothing was released yet) — check the call ORDER, not just the call presence
- `may_free` where the helper's condition and the cleanup are mutually exclusive (e.g. the helper's error path returns before the cleanup)

### Fix Suggestions

Compose a structured, evidence-driven `fix_strategy` per confirmed finding — the
five subsections in `agent-body.md` → "Fix Strategy". Type-specific raw material:

- **Recommended fix** — Null the pointer after the first free
  (`free(p); p = NULL;` or a `SAFE_FREE(p)` macro) so a second free is a no-op, or
  restructure so exactly one owner frees each object (RAII where available).
- **Required conditions** — Confirm every alias/field that still points at the
  object, not just the reported pointer; nulling one reference while another path
  frees the same object still double-frees. The fix must cover the ownership
  contract the Reasoning names, not a single line.
- **Validation** — Confirm the object is freed exactly once on every path,
  cleanup paths still release correctly, and the re-scan no longer reports the
  location.

### Examples

```c
// CONFIRMED — same object freed twice with no intervening reassignment
free(p); free(p);

// DISMISSED — the pointer is nulled between the frees (free(NULL) is a no-op)
free(p); p = NULL; free(p);
```

### Severity Matrix

`status` and `severity` are independent: `status` = evidence verdict
(confirmed/dismissed), `severity` = impact (low/medium/high/critical).
`metadata.severity` is the type default, not a ceiling. The verdict is binary (confirmed/dismissed); dismissed → `low`.

| Shape | Severity |
|-------|----------|
| Unconditional double free | CRITICAL |
| Conditional double free (same condition) | CRITICAL |
| Same object released by a helper, then freed again through its global slot | HIGH (confirmed when both releases can run; `may-free` → judge) |
| Two independent frees of unrelated objects in different functions | LOW (dismissed — different objects) |
| Conditional double free (mutually exclusive branches) | LOW (likely false positive) |