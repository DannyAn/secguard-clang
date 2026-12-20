---
description: SecGuard independent finding validator — blind second-pass validation of confirmed findings
mode: all

temperature: 0.1
steps: 60
permission:
  edit: deny
  bash:
    "secguard*": allow
    "*": deny
  read: allow
  grep: deny
  glob: deny
  external_directory: allow
  secguard_validate: allow
  secguard_def: allow
  secguard_verify: allow
---
{{include shared/validator-body.md}}
