---
name: injection
description: Classify injection evidence — command (CWE-78), SQL (CWE-89), argument (CWE-88), XML/XPath (CWE-91), CRLF (CWE-93), log (CWE-117) injection via taint flow to dangerous sinks.
license: MIT
compatibility: opencode,claude code,DSH
metadata:
  cwe: CWE-78
  severity: CRITICAL
  domain: security
---

## Injection Analysis (CWE-78, CWE-89, CWE-88, CWE-91, CWE-93, CWE-117)

### Evidence Patterns

#### Command Injection (CWE-78) — category: `command_injection`
- **INJECTION event** with category `command_injection`
- Unsafe function: `system()`, `popen()` with user-controlled input
- No input sanitization or use of safe alternative (`execve`)

#### SQL Injection (CWE-89) — category: `sql_injection`
- **INJECTION event** with category `sql_injection`
- String concatenation/sprintf to build SQL query
- No parameterized query (`sqlite3_prepare_v2` + `sqlite3_bind_text`)

#### Argument Injection (CWE-88) — category: `argument_injection`
- **INJECTION event** with category `argument_injection`
- Process-startup API (`execv`/`execvp`/`execve`/`posix_spawn`/`posix_spawnp`) whose argv argument is a bare identifier — the detector does NOT prove an element is non-constant; inspect the array. (`execl`/`execlp`/`execle` variadic args are each checked for a non-constant value.)
- The path argument (first param) is NOT this category — a tainted path is CWE-78

#### XML/XPath Injection (CWE-91) — category: `xml_xpath_injection` or `xml_injection`
- **INJECTION event** with category `xml_xpath_injection` (XPath eval) or `xml_injection` (XML parse)
- XPath: `xmlXPathEvalExpression()`, `xmlXPathEval()` with user-controlled expression
- XML: `xmlSAXParseDoc()`, `xmlParseDoc()`, `xmlReadDoc()`, `xsltApplyStylesheet()` with user-controlled document
- Precompiled XPath (`xmlXPathCompiledEval` with a `xmlXPathCompileExpr` result) is safe

#### CRLF Injection (CWE-93) — category: `crlf_injection`
- **INJECTION event** with category `crlf_injection`
- `fprintf`/`fputs`/`snprintf`/`send`/`write` writing to a protocol-header context (FILE* named `sock`/`conn`/`socket`/`resp`/`header`, or format string contains `\r\n`/`HTTP/`/`Header:`/`Set-Cookie:`/`Content-Type:`)
- Header value parameter is non-constant

#### Log Injection (CWE-117) — category: `log_injection`
- **INJECTION event** with category `log_injection`
- `syslog()`/`vsyslog()` (unconditional log sink) or `fprintf`/`fputs`/`fwrite` to a log-file context (FILE* named `log`/`logfile`/`audit`/`fp_log`)
- Message parameter is non-constant
- Structured logging APIs (`log_structured`/`json_log`/`log_field_set`) are safe

Evidence file fragments:
- **unsafe_call**: the sink call and its category
- **taint_source**: where the user-controlled value originates (when the taint filter proved one)
- **call_path**: the function is reachable from an entry point

### Hint Tokens (Verdict Basis)

| Token | Meaning | Your action |
|-------|---------|-------------|
| `tainted` | a taint chain from an untrusted source reaches the sink | the strongest signal — confirm unless a complete whitelist/parameterization is visible |
| `taint@none` | the pipeline found NO taint chain — NOT "proven safe" | judge the sink argument's origin from the `## Location` signature: a public entry-point parameter / external input is still attacker-reachable → confirm; an internal/trusted value → dismiss |
| `sanitizer@<fn>` | a sanitizer-named function `<fn>` is called earlier in the function — it may guard the source rather than this sink argument; the detector does not prove it is on the relevant dataflow path | find the call in the Code Context and judge whether `<fn>` actually guards this sink: a complete whitelist/parameterization dismisses, a partial blacklist that misses `|`/`$()`/backticks/quotes confirms |
| `cat@<name>` | the detector sub-category (`command_injection`/`sql_injection`/…) | selects which sink/taint rule applies |

### Safe Alternatives (P0 Exclusion)

| Unsafe | Safe Alternative | Why Safe |
|--------|-----------------|----------|
| `system(cmd)` | `execve(path, argv, env)` | No shell interpretation |
| `popen(cmd, ...)` | `fork + execv` | No shell interpretation |
| `sprintf(query, "...%s...", input)` | `sqlite3_prepare_v2 + bind` | Parameterized query |
| `xmlXPathEvalExpression(ctx, expr)` | `xmlXPathCompileExpr + xmlXPathCompiledEval` | Precompiled expression |
| `fprintf(sock, "Header: %s\r\n", input)` | `validate_header(input)` + `fprintf` | Header value sanitized |
| `syslog(LOG_INFO, "%s", input)` | `escape_newlines(input)` + `syslog` | Newlines stripped |

### Safe Wrappers (P1 Exemption)

> **These are project-specific NAMES, and the planner dismisses by name only.**
> It does not inspect the wrapper body or a `[contracts]` entry: a sink inside a
> containing function whose name is on this list is auto-dismissed and never
> reaches the classifier. A same-named function that does not validate is a
> pipeline false-negative, not a row you can confirm here.

| Wrapper | Guarantee |
|---------|-----------|
| `SafeQuery_prepare(db, sql)` | Uses prepared statement |
| `SafeQuery_bind_text(q, idx, val)` | Binds parameter safely |
| `SafeQuery_exec(q)` | Executes prepared statement |
| `SafeExecArg(path, argv)` | Validates exec argument array |
| `validate_exec_arg(arg)` | Validates single exec argument |
| `sanitize_argv(argv)` | Sanitizes argument array |
| `strip_crlf(s)` / `escape_crlf(s)` | Strips/escapes CRLF characters |
| `validate_header(h)` / `sanitize_header_value(h)` | Validates header value |
| `escape_newlines(s)` / `strip_newlines(s)` | Escapes/strips newlines for log |
| `validate_log(s)` / `sanitize_log_message(s)` | Validates log message |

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
| `command_injection`: `system()` with user input, no sanitization | **confirmed** |
| `command_injection`: `system()` with user input + whitelist/validation | **false-positive** |
| `command_injection`: `execve()` with fixed path + args | **false-positive** |
| `sql_injection`: `sprintf` building SQL with user input | **confirmed** |
| `sql_injection`: `sqlite3_prepare_v2 + bind_text` | **false-positive** |
| `sql_injection`: `sqlite3_exec` with concatenated query | **confirmed** |
| `argument_injection`: `execve(path, argv)` with a non-constant, attacker-controlled argv element and no sanitization | **confirmed** |
| `argument_injection`: `execve(path, argv)` with all-constant argv | **false-positive** |
| `argument_injection`: `SafeExecArg` wrapper used | **false-positive** — the planner auto-dismisses by containing-function name; such rows never reach you |
| `xml_xpath_injection`: `xmlXPathEvalExpression(ctx, expr)` with user input | **confirmed** |
| `xml_xpath_injection`: `xmlXPathCompiledEval` with precompiled expression | **false-positive** |
| `xml_injection`: `xmlSAXParseDoc(NULL, doc, 0)` with user input | **confirmed** |
| `xml_injection`: `xmlSAXParseDoc` with constant document | **false-positive** |
| `crlf_injection`: `fprintf(sock, "Header: %s\r\n", input)` with user input | **confirmed** |
| `crlf_injection`: `fprintf(sock, "Header: const\r\n")` constant header | **false-positive** |
| `crlf_injection`: `validate_header(input)` used | **false-positive** — name-based auto-dismissal; the wrapper body is not checked and such rows never reach you |
| `log_injection`: `syslog(LOG_INFO, "%s", input)` with user input | **confirmed** |
| `log_injection`: `syslog(LOG_INFO, "const")` constant message | **false-positive** |
| `log_injection`: `escape_newlines(input)` used | **false-positive** — name-based auto-dismissal; the wrapper body is not checked and such rows never reach you |
| `log_injection`: Structured logging API (`log_structured`) whose body escapes/structures the message | **false-positive** (verified) |

### CWE Boundary Disambiguation

#### CWE-78 (Command Injection) vs CWE-88 (Argument Injection)
- **CWE-78**: shell-invoking sink (`system`/`popen`/`ShellExecute`) OR execv* with **tainted path** (first argument) — shell metacharacter interpretation or path hijacking
- **CWE-88**: execv*/posix_spawn with **tainted argument array** (argv[1..]) — parameter boundary injection, no shell interpretation
- **Rule**: the injection point decides — path → CWE-78, argv → CWE-88

#### CWE-93 (CRLF Injection) vs CWE-117 (Log Injection)
- **CWE-93**: sink is a **protocol-header / HTTP-response** context (FILE* named sock/conn/socket/resp/header, or format string contains \r\n/HTTP//Header:/Set-Cookie:/Content-Type:)
- **CWE-117**: sink is a **log** context (`syslog`/`vsyslog` unconditionally, or FILE* named log/logfile/audit/fp_log)
- **Rule**: the sink semantic decides — protocol header → CWE-93, log → CWE-117
- **Fail-safe**: when the sink context is ambiguous (e.g. `fprintf(fp, "%s\n", x)` with an unclassifiable `fp`), **no event is produced** — better to miss a candidate than to misclassify it

### Common Edge Cases (P3)
- **Partial blacklist**: `is_safe_input()` filtering `;` but not `&&`, `||`, `$()` → **confirmed** (incomplete sanitization is still injectable)
- **TOCTOU**: Check then use with race window → **not an injection** (route to race-condition, do not confirm as injection)
- **Format string**: `printf(user_input)` without format → **confirmed** (CWE-134, route to format-string if it surfaces there)
- **Precompiled XPath**: `compiled = xmlXPathCompileExpr("//const"); xmlXPathCompiledEval(compiled, ctx)` → **false-positive** (parameterized)

### Fix Suggestions

Compose a structured, evidence-driven `fix_strategy` per confirmed finding — the
five subsections in `agent-body.md` → "Fix Strategy". Type-specific raw material:

- **Recommended fix** — Replace the tainted sink with the parameterized form the
  finding names: command → `execve` with an argument array (never `system`); SQL →
  prepared statements; XML/XPath → `xmlXPathCompileExpr`; CRLF/log → strip or
  escape newlines (`validate_header` / `escape_newlines`).
- **Required conditions** — Validate against a whitelist, not a blacklist, and run
  the sanitizer on every path from the source to the sink. Do not "escape" by
  deleting dangerous characters in a way that still allows a bypass, and do not
  keep `system()` while filtering arguments.
- **Validation** — Confirm the tainted input can no longer reach the sink
  unsanitized, the whitelist covers the sink's grammar, and the re-scan no longer
  reports the location.

### Examples

```c
// CONFIRMED — attacker-controlled argument reaches a shell sink, no whitelist
char cmd[256]; snprintf(cmd, sizeof cmd, "ls %s", argv[1]); system(cmd);

// DISMISSED — a constant command (no attacker-controlled component)
system("ls -l");
```

### Severity Matrix

`status` and `severity` are independent: `status` = evidence verdict
(confirmed/dismissed), `severity` = impact (low/medium/high/critical).
`metadata.severity` is the type default, not a ceiling. The verdict is binary (confirmed/dismissed); dismissed → `low`.

| Shape | Severity |
|-------|----------|
| Command injection (CWE-78): tainted input reaches `system`/`popen` | CRITICAL |
| SQL injection (CWE-89): tainted input reaches a concatenated/sprintf query | CRITICAL |
| Argument injection (CWE-88): tainted argv reaches `execve`/`posix_spawn` | HIGH |
| XML/XPath injection (CWE-91): tainted input reaches XPath/XML sink | HIGH |
| CRLF injection (CWE-93): tainted input reaches protocol-header sink | HIGH |
| Log injection (CWE-117): tainted input reaches log sink | MEDIUM |
| TOCTOU / unproven taint reaching the sink | HIGH (dismissed) |
