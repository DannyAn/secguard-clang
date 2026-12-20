---
name: switch-fallthrough
description: Classify switch control-flow evidence — a case that falls through or an enum switch missing its default. Maps to CWE-484/478.
license: MIT
compatibility: opencode,claude code,DSH
metadata:
  cwe: CWE-484
  severity: MEDIUM
  domain: security
---

## Switch Fallthrough Analysis (CWE-484/478)

### Evidence Pattern
A switch-fallthrough candidate has:
- **switch_flow**: the fallthrough site or the missing-default switch, with
  category `fallthrough` (a non-empty case whose last statement does not
  terminate) or `missing_default` (a switch that does not effectively handle an
  unknown value — either an enum switch that does not cover every enumerator,
  or a state/status/type/error dispatch whose unhandled value leaves downstream
  state stale)
- **call_path**: The function is reachable from an entry point

### Hint Tokens (Verdict Basis)

| Token | Meaning | Your action |
|-------|---------|-------------|
| `fall@yes` | the case body is non-empty and its last statement does not terminate | control falls into the next case — judge intent |
| `comment@none` | no exemption comment sits between this case and the next | the pipeline already suppressed documented fallthroughs |
| `case_end@<kind>` | the case's last statement kind | it does not break/return/goto, so the fallthrough is structural |
| `enum@<name>(covered N/M)` | the enum type and its coverage | not every enumerator is covered and there is no default |
| `unhandled@<enum_gap\|loop_progress\|unhandled_state>` | the CWE-478 sub-shape | enum_gap = uncovered enumerator; loop_progress = a written variable is read by the enclosing loop's continuation; unhandled_state = a state/status/type/error selector writes a variable consumed downstream |
| `state@<v1,v2,...>` | the state variables the switch writes that are read after it | an unhandled value leaves them stale/unset — judge whether that value can reach the switch |
| `default@<none\|empty>` | how the switch handles an unknown value | `none` = no default; `empty` = a no-op default (comment/`;`/bare break), which does not handle it either |

All missing-default shapes are heuristics — the pipeline never auto-confirms
them. A `fall@yes` row needs the `## Code Context` to judge whether the next
case is an independent semantic action (confirm) or the same-action
continuation of a ladder (dismiss). An `enum@`/`unhandled@` row needs you to judge
whether the uncovered/unhandled value is genuinely unreachable or
validated-upstream (dismiss) or an externally-controllable value with no handler
(confirm). A `unhandled@loop_progress` row also carries the CWE-835 angle: if the
loop genuinely cannot advance, that non-termination finding belongs to the loop
termination analysis; this row explains the unhandled-state root cause.

### Detection Logic
1. For each `switch_statement`, iterate its `case_statement` children in order
2. A case whose body is non-empty and whose last statement is not
   break/continue/return/goto/noreturn-call, with no `fall through`-style
   comment before the next case, is emitted as `fallthrough`. A next case whose
   body starts with a terminator is suppressed (no shared statement)
3. An enum switch that covers fewer than all non-sentinel enumerators and has no
   default is emitted as `missing_default` (`unhandled@enum_gap`)
4. A switch whose default is absent or a no-op, that (a) updates a variable the
   enclosing loop's continuation reads (`unhandled@loop_progress`) or (b) dispatches
   on a state/status/type/error/enum selector, or a function-parameter selector,
   and writes a variable consumed downstream (`unhandled@unhandled_state`), is
   emitted as `missing_default`
5. Emit `SWITCH_FLOW`; both categories are suspected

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
| `fall@yes` + `comment@none` and the next case is an independent semantic action (a command code / message type, not a continuation) | **confirmed** |
| `enum@<name>(covered N/M)` and the uncovered members are externally-controllable with no handler | **confirmed** |
| `unhandled@loop_progress` and the unhandled value can actually reach the switch, so the loop's progress variable can stay stale | **confirmed** |
| `unhandled@unhandled_state` and the selector value is externally-controllable (network packet type / error code / state), leaving a downstream state/result variable stale or unset | **confirmed** |
| a same-semantic ladder (e.g. accumulating bits through consecutive cases) | **dismissed** |
| the switch's input is normalized/validated upstream, or the uncovered/unhandled values are unreachable, or the written variable is re-assigned before any downstream use | **dismissed** |
| a `default` that effectively handles the unknown value (returns an error / resets state / aborts) — the detector never emits `missing_default` when the default is effective | **false-positive** |
| an EXEMPTION MARKER the detector recognises — an exact-prefix comment (`/* fall through */`, `// fallthrough`) | **false-positive** (the detector never emits it) |
| a comment the detector does NOT recognise as an exemption (a non-prefix phrase like `/* deliberately fall through to default */`) or an attribute/macro idiom (`[[fallthrough]]`, `__attribute__((fallthrough))`, bare `fallthrough;`) | still reaches you as **suspected** — judge intent, do NOT assume it was exempted |

The pipeline has already applied the comment exemption and the next-case
terminator suppression, so what remains is still frequently an intentional
fallthrough — the deciding question is whether the two cases are independent
semantic actions.

### Common False Positives
- A fallthrough ladder where the cases are consecutive refinements of one action
- A switch whose input is validated upstream (the missing/unhandled values
  cannot reach the switch)
- A `default` that already effectively handles the unknown value (the detector
  never emits `missing_default` when the default returns/aborts/resets state)
- A switch that writes no downstream state, or whose written variable is
  re-assigned before it is consumed — an unhandled value has no observable
  impact
- An enum switch whose sentinel/count enumerators (`*_MAX`, `*_COUNT`, `*_NUM`,
  `*_SIZE`, `*_END`, `*_LAST`) are excluded from the coverage requirement

### Fix Suggestions

Compose a structured, evidence-driven `fix_strategy` per confirmed finding — the
five subsections in `agent-body.md` → "Fix Strategy". Type-specific raw material:

- **Recommended fix** — Terminate each independent case with `break`/`return`, add
  an explicit `/* fall through */` marker where the fallthrough is intended, and
  add a `default` that handles or rejects unknown enum values.
- **Required conditions** — Decide per case whether the fallthrough is intended
  (a ladder) or a bug; do not blanket-insert `break` into a deliberate fallthrough
  ladder without marking it.
- **Validation** — Confirm each case's control flow is as intended, the default
  covers unknown values, and the re-scan no longer reports the location.

### Examples

```c
// CONFIRMED — two independent semantic actions fall together with no exemption
case CMD_A: x = 1; case CMD_B: use(x);

// DISMISSED — a documented fallthrough ladder (the marker suppresses it)
case CMD_A: x |= 1; /* fall through */ case CMD_B: x |= 2;

// CONFIRMED (unhandled@loop_progress) — an unhandled state leaves the loop stuck
while (state != STATE_DONE) {
    switch (state) {
    case STATE_RECV:    state = receive(); break;
    case STATE_PROCESS: state = STATE_RECV; break;
    }   // no default: an unknown state never advances
}

// CONFIRMED (unhandled@unhandled_state) — an unhandled message type leaves result stale
int result = 0;
switch (msg_type) {
case MSG_A: result = handle_a(); break;
case MSG_B: result = handle_b(); break;
}   // no default: an unknown message type leaves result 0
return result;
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
| `missing_default` on an externally-controllable enum | attacker can force an unhandled value | HIGH |
| ordinary `fallthrough` | a local control-flow bug | MEDIUM |
