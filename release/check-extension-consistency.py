#!/usr/bin/env python3
"""Verify cross-platform consistency of the SecGuard extension (single source of truth).

Two drift classes are checked:

1. Turn budget — the shared batch-capacity model (shared/command-instructions.md
   `MAXTURNS`) sizes subagent batches from the turn cap; every platform's agent
   must declare the SAME cap in its native field:
     - Claude Code   : maxTurns  (claude-code/.claude/agents/security-auditor.md)
     - Claude CAC    : maxTurns  (claude-cac/.cac/agents/security-auditor.md)
     - OpenCode      : steps     (opencode/agents/security-auditor.md)
     - OpenCode-NGA  : steps     (opencode-nga/opencode.json)
   The OpenCode plugin (opencode/index.ts) must NOT hardcode `steps` — it reads
   them from the frontmatter.

2. Tool registration — the `secguard_*` tools must agree across:
     - opencode/index.ts `SECGUARD_TOOLS` array
     - opencode/tools/*.ts filenames
     - opencode-nga/opencode.json `permission` keys (OpenCode-NGA relies on the
       old fork's extension loader registering tools/*.ts, so the permission list
       and the tool files must never drift apart)

3. Subagent persistence — the security-auditor worker has NO Bash on OpenCode-NGA,
   so it persists via the `secguard_report` MCP tool (granted `secguard_report` +
   `secguard_db` + `secguard_schema` + `secguard_def`). And the fork must register
   every `secguard_*` tool via its `index.ts` entry point (`package.json` `main: index.ts` → `server.tool`)
   — the fork's extensions/ loader does NOT auto-discover tools/*.ts; without
   index.ts + package.json the tools are never exposed (the v0.5.4 "no secguard_*
   tools" smoke failure). Guarded:
     - opencode-nga/package.json `main` = index.ts, and opencode-nga/index.ts
       `tool: { ... }` registers all secguard_* tools
     - opencode/agents/security-auditor.md + opencode-nga agent permission allow
       `secguard_report`/`secguard_db`/`secguard_schema`/`secguard_def`
     - claude-code + claude-cac `tools:` must include `Bash(secguard *)` + `Write`
       (the shell-only persistence surface); missing either = silent data loss

4. Skill template — every `shared/skills/<type>/SKILL.md` must conform to the
   one shared template (18 of the 20 already do; `uninit` + `resource-leak` were
   the lone outliers until v0.6.2). A conforming skill:
     - carries YAML frontmatter whose `name:` matches its directory (a skill
       without frontmatter never loads — v0.5.x `uninit` + `resource-leak` were
       invisible, the runtime answering `Skill "<type>" not found`, so the agent
       classified from agent-body alone and the wrong rule in an unloaded skill
       was never exercised or noticed)
     - has NO H1; its title is the `## <Type> Analysis (...)` heading
     - defines `### Classification Rules` with the standard
       `| Condition | Classification |` table, naming `confirmed` and
       `false-positive` (the verdict is binary: `suspected` is not a verdict)
   This guard is structural only: it cannot catch two skills that contradict
   each other on the same defect shape (the v0.6.2 `resource-leak` vs
   `memory-leak` bug) — that stays a review responsibility.

Exits non-zero on any drift so the release build fails instead of shipping an
inconsistent extension.
"""

import json
import os
import re
import sys

EXT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "extension")
RELEASE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "release")
NAMESPACE = "secguard-clang"


def fail(msg):
    print(f"EXTENSION CONSISTENCY CHECK FAILED: {msg}", file=sys.stderr)
    sys.exit(1)


def read(rel):
    with open(os.path.join(EXT, rel), encoding="utf-8") as f:
        return f.read()


def md_field(text, field):
    m = re.search(rf"^{field}:\s*(\d+)", text, re.M)
    return m.group(1) if m else None


def check_turn_budget():
    ci = read("shared/command-instructions.md")
    m = re.search(r"`MAXTURNS`\s*\|\s*(\d+)", ci)
    if not m:
        fail("MAXTURNS not found in shared/command-instructions.md")
    canonical = m.group(1)

    decls = {
        "claude-code maxTurns (.claude/agents/security-auditor.md)":
            md_field(read("claude-code/.claude/agents/security-auditor.md"), "maxTurns"),
        "claude-cac maxTurns (.cac/agents/security-auditor.md)":
            md_field(read("claude-cac/.cac/agents/security-auditor.md"), "maxTurns"),
        "opencode steps (agents/security-auditor.md)":
            md_field(read("opencode/agents/security-auditor.md"), "steps"),
        "claude-code maxTurns (.claude/agents/security-validator.md)":
            md_field(read("claude-code/.claude/agents/security-validator.md"), "maxTurns"),
        "claude-cac maxTurns (.cac/agents/security-validator.md)":
            md_field(read("claude-cac/.cac/agents/security-validator.md"), "maxTurns"),
        "opencode steps (agents/security-validator.md)":
            md_field(read("opencode/agents/security-validator.md"), "steps"),
    }

    try:
        nga = json.loads(read("opencode-nga/opencode.json"))
        decls["opencode-nga steps (opencode.json)"] = str(nga["agent"]["security-auditor"]["steps"])
        decls["opencode-nga validator steps (opencode.json)"] = str(nga["agent"]["security-validator"]["steps"])
    except (KeyError, json.JSONDecodeError) as e:
        fail(f"opencode-nga/opencode.json: {e}")

    for name, value in decls.items():
        if value != canonical:
            fail(f"{name} = {value}, expected {canonical}")

    idx = read("opencode/index.ts")
    if re.search(r"steps:\s*\d", idx):
        fail("opencode/index.ts hardcodes steps; read it from agents/security-auditor.md frontmatter")

    print(f"  turn budget: {canonical} turns across all platforms")


def check_tools():
    idx = read("opencode/index.ts")
    m = re.search(r"const SECGUARD_TOOLS = \[(.*?)\]", idx, re.S)
    if not m:
        fail("SECGUARD_TOOLS array not found in opencode/index.ts")
    index_tools = set(re.findall(r'"([^"]+)"', m.group(1)))

    tools_dir = os.path.join(EXT, "opencode", "tools")
    file_tools = {f[:-3] for f in os.listdir(tools_dir) if f.endswith(".ts")}

    try:
        nga = json.loads(read("opencode-nga/opencode.json"))
        nga_perms = {k for k in nga.get("permission", {}) if k.startswith("secguard_")}
    except json.JSONDecodeError as e:
        fail(f"opencode-nga/opencode.json: {e}")

    if index_tools != file_tools:
        only_idx = sorted(index_tools - file_tools)
        only_files = sorted(file_tools - index_tools)
        fail(f"SECGUARD_TOOLS != tools/*.ts: only-in-index={only_idx}, only-in-files={only_files}")

    if index_tools != nga_perms:
        only_idx = sorted(index_tools - nga_perms)
        only_nga = sorted(nga_perms - index_tools)
        fail(f"SECGUARD_TOOLS != opencode-nga permission keys: only-in-index={only_idx}, only-in-nga={only_nga}")

    print(f"  tools: {len(index_tools)} secguard_* tools consistent (index.ts == tools/*.ts == opencode-nga)")


SHELL_TOOLS_REQUIRED = {"Bash(secguard *)", "Read", "Write", "Glob", "Grep", "Skill"}

# The subagent persists via MCP on OpenCode hosts (no Bash there); these are the
# tools the agent-body.md write/review/id-lookup flow actually calls.
SUBAGENT_PERSIST_TOOLS = {"secguard_report", "secguard_db", "secguard_schema"}
# The definition lookup is not a persistence tool, but both OpenCode hosts must
# expose it to the subagent: without it the fallback is a whole-repo grep.
SUBAGENT_LOOKUP_TOOLS = {"secguard_def"}
# The validator is a BLIND second pass: it may list/write validation and look up
# definitions/machine claims, but must not be able to read the first-pass DB,
# reports, or run audit/finalize. This is a least-privilege + independence guard.
VALIDATOR_REQUIRED_TOOLS = {"secguard_validate", "secguard_def", "secguard_verify"}
VALIDATOR_FORBIDDEN_TOOLS = {
    "secguard_report", "secguard_review", "secguard_scan", "secguard_index",
    "secguard_plan", "secguard_status", "secguard_db", "secguard_schema",
    "secguard_types", "secguard_metrics", "secguard_finalize",
}
SHELL_VALIDATOR_TOOLS_REQUIRED = {"Bash(secguard *)", "Read", "Write"}


def _secguard_tool_names():
    idx = read("opencode/index.ts")
    m = re.search(r"const SECGUARD_TOOLS = \[(.*?)\]", idx, re.S)
    if not m:
        fail("SECGUARD_TOOLS array not found in opencode/index.ts")
    return set(re.findall(r'"([^"]+)"', m.group(1)))


def check_agent_permissions():
    secguard_tools = _secguard_tool_names()

    # The fork loads plugins/secguard-context.ts (referenced by opencode.json
    # `plugin: ["secguard-context"]`); its v1 `Hooks.tool` is where the
    # secguard_* tools MUST be registered. The fork does NOT auto-discover
    # tools/*.ts and does NOT load the v2 {id,server} index.ts default export
    # (that's upstream OpenCode only). Keep index.ts registered too as the
    # upstream-compatible entry point.
    nga_plugin = read("opencode-nga/plugins/secguard-context.ts")
    tool_block = re.search(r"tool:\s*\{([^}]*)\}", nga_plugin, re.S)
    if not tool_block:
        fail("opencode-nga/plugins/secguard-context.ts: missing `tool: { ... }` registration")
    registered = set(re.findall(r"(secguard_\w+)", tool_block.group(1)))
    if registered != secguard_tools:
        fail(f"opencode-nga/plugins/secguard-context.ts tool hook: registered {sorted(registered)}, expected {sorted(secguard_tools)}")

    nga_pkg = json.loads(read("opencode-nga/package.json"))
    if nga_pkg.get("main") != "index.ts":
        fail(f"opencode-nga/package.json: main must be index.ts, got {nga_pkg.get('main')}")
    nga_index = read("opencode-nga/index.ts")
    idx_block = re.search(r"tool:\s*\{([^}]*)\}", nga_index, re.S)
    if not idx_block:
        fail("opencode-nga/index.ts: missing `tool: { ... }` registration")
    idx_registered = set(re.findall(r"(secguard_\w+)", idx_block.group(1)))
    if idx_registered != secguard_tools:
        fail(f"opencode-nga/index.ts tool hook: registered {sorted(idx_registered)}, expected {sorted(secguard_tools)}")

    # OpenCode / OpenCode-NGA subagent: no Bash, so it must be granted the
    # persistence MCP tools (secguard_report + db/schema).
    oc_agent = read("opencode/agents/security-auditor.md")
    oc_granted = {m.group(1) for m in re.finditer(r"^\s*(secguard_\w+):\s*allow", oc_agent, re.M)}
    if SUBAGENT_PERSIST_TOOLS - oc_granted:
        fail(f"opencode agents/security-auditor.md: subagent missing {sorted(SUBAGENT_PERSIST_TOOLS - oc_granted)}")
    if SUBAGENT_LOOKUP_TOOLS - oc_granted:
        fail(f"opencode agents/security-auditor.md: subagent missing {sorted(SUBAGENT_LOOKUP_TOOLS - oc_granted)}")

    try:
        nga = json.loads(read("opencode-nga/opencode.json"))
        nga_perm = nga.get("agent", {}).get("security-auditor", {}).get("permission", {})
    except json.JSONDecodeError as e:
        fail(f"opencode-nga/opencode.json: {e}")
    nga_granted = {k for k, v in nga_perm.items() if k.startswith("secguard_") and v == "allow"}
    if SUBAGENT_PERSIST_TOOLS - nga_granted:
        fail(f"opencode-nga agent.security-auditor.permission: subagent missing {sorted(SUBAGENT_PERSIST_TOOLS - nga_granted)}")
    if SUBAGENT_LOOKUP_TOOLS - nga_granted:
        fail(f"opencode-nga agent.security-auditor.permission: subagent missing {sorted(SUBAGENT_LOOKUP_TOOLS - nga_granted)}")

    for name, rel in [
        ("claude-code", "claude-code/.claude/agents/security-auditor.md"),
        ("claude-cac", "claude-cac/.cac/agents/security-auditor.md"),
    ]:
        text = read(rel)
        tm = re.search(r"^tools:\s*(.+)$", text, re.M)
        if not tm:
            fail(f"{name} agents/security-auditor.md: missing tools: field")
        tools = {t.strip() for t in tm.group(1).split(",") if t.strip()}
        missing = SHELL_TOOLS_REQUIRED - tools
        if missing:
            fail(f"{name} agents/security-auditor.md: tools missing {sorted(missing)}")

    # The independent validator is structurally blind: least-privilege tools,
    # no first-pass read/audit/finalize capability. Check both OpenCode hosts.
    oc_validator = read("opencode/agents/security-validator.md")
    oc_v_granted = {m.group(1) for m in re.finditer(r"^\s*(secguard_\w+):\s*allow", oc_validator, re.M)}
    if VALIDATOR_REQUIRED_TOOLS - oc_v_granted:
        fail(f"opencode agents/security-validator.md: missing {sorted(VALIDATOR_REQUIRED_TOOLS - oc_v_granted)}")
    if VALIDATOR_FORBIDDEN_TOOLS & oc_v_granted:
        fail(f"opencode agents/security-validator.md: must not grant {sorted(VALIDATOR_FORBIDDEN_TOOLS & oc_v_granted)}")

    try:
        nga = json.loads(read("opencode-nga/opencode.json"))
        nga_v_perm = nga.get("agent", {}).get("security-validator", {}).get("permission", {})
    except json.JSONDecodeError as e:
        fail(f"opencode-nga/opencode.json: {e}")
    nga_v_granted = {k for k, v in nga_v_perm.items() if k.startswith("secguard_") and v == "allow"}
    if VALIDATOR_REQUIRED_TOOLS - nga_v_granted:
        fail(f"opencode-nga agent.security-validator.permission: missing {sorted(VALIDATOR_REQUIRED_TOOLS - nga_v_granted)}")
    if VALIDATOR_FORBIDDEN_TOOLS & nga_v_granted:
        fail(f"opencode-nga agent.security-validator.permission: must not grant {sorted(VALIDATOR_FORBIDDEN_TOOLS & nga_v_granted)}")

    for name, rel in [
        ("claude-code", "claude-code/.claude/agents/security-validator.md"),
        ("claude-cac", "claude-cac/.cac/agents/security-validator.md"),
    ]:
        text = read(rel)
        tm = re.search(r"^tools:\s*(.+)$", text, re.M)
        if not tm:
            fail(f"{name} agents/security-validator.md: missing tools: field")
        tools = {t.strip() for t in tm.group(1).split(",") if t.strip()}
        missing = SHELL_VALIDATOR_TOOLS_REQUIRED - tools
        if missing:
            fail(f"{name} agents/security-validator.md: tools missing {sorted(missing)}")

    print("  subagent persistence: security-auditor report/def MCP + security-validator validate/def/verify MCP (opencode + opencode-nga); Bash+Write shell agents")


def check_skills():
    """Enforce the single skill template on every SKILL.md.

    A skill is recognized only by its `name:` frontmatter, which must match the
    directory the runtime resolves. The v0.5.x `uninit` + `resource-leak` skills
    shipped without frontmatter and were invisible to the agent; a skill that
    never loads is also never reviewed, so a wrong rule can rot in it unseen.
    They were also the only two that never adopted the shared template (H2 title,
    `### Classification Rules` + table). Enforce both the load contract and the
    template here so neither can drift back.
    """
    skills_dir = os.path.join(EXT, "shared", "skills")
    names = sorted(
        d for d in os.listdir(skills_dir)
        if os.path.isfile(os.path.join(skills_dir, d, "SKILL.md"))
    )
    if not names:
        fail("shared/skills: no SKILL.md files found")

    for name in names:
        text = read(f"shared/skills/{name}/SKILL.md")
        where = f"shared/skills/{name}/SKILL.md"

        if not text.lstrip().startswith("---"):
            fail(f"{where}: missing YAML frontmatter — the skill will not load")
        m = re.search(r"^name:\s*(\S+)\s*$", text, re.M)
        if not m:
            fail(f"{where}: frontmatter has no `name:` field")
        if m.group(1) != name:
            fail(f"{where}: frontmatter name = {m.group(1)}, expected {name}")

        if re.search(r"^#\s+\S", text, re.M):
            fail(f"{where}: has an H1 title; the template uses the H2 `## <Type> Analysis (...)` heading")
        if not re.search(r"^##\s+\S", text, re.M):
            fail(f"{where}: missing the H2 `## <Type> Analysis (...)` title")
        if not re.search(r"^### Classification Rules\s*$", text, re.M):
            fail(f"{where}: missing the `### Classification Rules` section")

        cm = re.search(r"^### Classification Rules\s*$", text, re.M)
        if not re.search(r"^\|\s*Condition\s*\|\s*Classification\s*\|", text[cm.end():], re.M):
            fail(f"{where}: `### Classification Rules` must open with the standard `| Condition | Classification |` table")
        body = text[cm.end():]
        for verdict in ("confirmed", "false-positive"):
            if verdict not in body:
                fail(f"{where}: `### Classification Rules` never names `{verdict}`")

        # Every skill must state the evidence-closure rule: the candidate already
        # embeds the in-scan callee body (`## Callee Definition`) and project
        # macro bodies (`## Macro Definition`); a fact that is not embedded is
        # resolved with `secguard def`, never a repo-wide grep. A skill that
        # omits this lets the per-type prompt contradict the global agent-body
        # rule (the integer-overflow/log-grep regression).
        if not re.search(r"^### Evidence closure\b", text, re.M):
            fail(f"{where}: missing `### Evidence closure` — every skill must state the embedded callee/macro + def/no-grep rule")
        em = re.search(r"^### Evidence closure\b(.*?)(?=^### |\Z)", text, re.M | re.S)
        for needle in ("## Callee Definition", "## Macro Definition", "secguard def"):
            if not em or needle not in em.group(1):
                fail(f"{where}: `### Evidence closure` missing `{needle}`")

    print(f"  skills: {len(names)} SKILL.md conform to the load contract + shared template + evidence closure")


def check_dsh_preset():
    """Guard the DeepSeek Harness preset's persona.

    dsh-persona's config schema is `prefix` (required) — a `text:` key is
    silently dropped, which loses the ENTIRE SecGuard workflow from the agent's
    system prompt with no error anywhere. The persona must also carry the
    parallel scale gate + `subagent` dispatch so the DSH agent cannot silently
    regress to serial-only scanning.
    """
    where = "deepseek-harness/agent.cordis.yml"
    text = read(where)
    m = re.search(r"- id:\s*persona\b.*?config:(.*?)(?=\n- id:|\Z)", text, re.S)
    if not m:
        fail(f"{where}: persona row not found")
    cfg = m.group(1)
    if re.search(r"^\s*text:", cfg, re.M):
        fail(f"{where}: persona config uses `text:` — dsh-persona requires `prefix:` (silent persona loss)")
    if not re.search(r"^\s*prefix:", cfg, re.M):
        fail(f"{where}: persona config missing the required `prefix:` key")
    if "type_count" not in text or "subagent" not in text:
        fail(f"{where}: persona missing the parallel scale gate + subagent dispatch — must not drift back to serial-only")

    # The preset re-declares tool rows the base already provides; those rows must
    # still carry every config field their package schema marks required, or the
    # whole preset fails to mount with "failed to apply loader entry". Guard the
    # two required fields the preset owns (more would be whack-a-mole — DSH's
    # schemas live outside this repo, so catch the ones that already bit).
    fs = re.search(r"- id:\s*tool-fs-search\b.*?config:(.*?)(?=\n- id:|\Z)", text, re.S)
    if not fs or not re.search(r"^\s*sampleOverCapGlobResults:", fs.group(1), re.M):
        fail(f"{where}: tool-fs-search config missing `sampleOverCapGlobResults` — required by dsh-tool-fs-search (preset fails to mount)")
    print("  dsh preset: persona uses `prefix:` + required tool configs present")


def check_plugin_packaging():
    """Guard the market-plugin packaging invariants.

    - The plugin manifest `name` IS the TUI namespace (slash commands become
      /<name>:<command>, skills /<name>:<skill>). It must stay `secguard-clang`
      uniformly — never carry a per-platform suffix (secguard-clang-claude-code
      etc.), or the command would become /secguard-clang-<platform>:secguard.
    - The bin/secguard dispatch shim templates must exist (injected at build time).
    - The OpenCode tools must resolve ONLY the plugin's bundled bin/; there is no
      PATH fallback (a stale global binary must never shadow the plugin build).
    """
    for rel in (
        "opencode/package.json",
        "opencode-nga/codeagent-extension.json",
        "opencode-nga/package.json",
        "claude-code/.claude-plugin/plugin.json",
        "claude-cac/.cac-plugin/plugin.json",
    ):
        try:
            data = json.loads(read(rel))
        except json.JSONDecodeError as e:
            fail(f"{rel}: {e}")
        if data.get("name") != NAMESPACE:
            fail(f"{rel}: name = {data.get('name')!r}, expected {NAMESPACE!r} (TUI namespace must stay uniform)")

    for asset in ("shim-secguard.sh", "shim-secguard.cmd", "plugins-README.md"):
        if not os.path.isfile(os.path.join(RELEASE, asset)):
            fail(f"release/{asset} missing — required for the market plugin bundle")

    shared = read("opencode/findSecguard.ts")
    if 'path.join(pluginDir, "bin",' not in shared:
        fail("opencode/findSecguard.ts: findSecguard no longer resolves the bundled plugin bin/ (market install would miss the binary)")
    if 'return "secguard"' in shared or "return 'secguard'" in shared:
        fail("opencode/findSecguard.ts: must not fall back to PATH 'secguard' (issue #294/#295)")
    if "throw new Error" not in shared:
        fail("opencode/findSecguard.ts: missing the explicit bundled-binary error path")

    for rel in (
        "opencode/agents/security-validator.md",
        "claude-code/.claude/agents/security-validator.md",
        "claude-cac/.cac/agents/security-validator.md",
    ):
        if not os.path.isfile(os.path.join(EXT, rel)):
            fail(f"{rel} missing — Step 5.5 needs the dedicated blind validator agent")
    idx_text = read("opencode/index.ts")
    if "function loadAgents" not in idx_text or "Object.assign(cfg.agent, loadAgents())" not in idx_text:
        fail("opencode/index.ts: must load every agents/*.md (security-validator included), not only security-auditor")
    with open(os.path.join(RELEASE, "build-packages.sh"), encoding="utf-8") as f:
        bp = f.read()
    for source, minimum in (
        ("$EXTENSION_DIR/opencode/agents/security-validator.md", 2),
        ("$EXTENSION_DIR/claude-code/.claude/agents/security-validator.md", 1),
        ("$EXTENSION_DIR/claude-cac/.cac/agents/security-validator.md", 1),
    ):
        if bp.count(source) < minimum:
            fail(f"release/build-packages.sh: master package does not expand {source} in all required platform dirs")
    if 'agents/security-validator.md' not in bp:
        fail("release/build-packages.sh: validate_plugin_dir does not require agents/security-validator.md")

    for fn in os.listdir(os.path.join(EXT, "opencode", "tools")):
        if not fn.endswith(".ts"):
            continue
        text = read(f"opencode/tools/{fn}")
        if 'from "../findSecguard"' not in text:
            fail(f"opencode/tools/{fn}: does not import the shared findSecguard resolver")
        if "function findSecguard" in text:
            fail(f"opencode/tools/{fn}: must not define its own findSecguard (use the shared resolver)")

    installer = os.path.join(RELEASE, "install.sh.tmpl")
    with open(installer, encoding="utf-8") as f:
        installer_text = f.read()
    for target in ("OC_TARGET_DIR", "OC_NGA_TARGET_DIR"):
        if f'sg_cp_record "$src/findSecguard.ts" "${target}/findSecguard.ts"' not in installer_text:
            fail(
                f"release/install.sh.tmpl does not install findSecguard.ts into {target} — every tool "
                "imports ../findSecguard, so the plugin fails to resolve, OpenCode silently skips the "
                "whole plugin, and no commands/tools/agent appear"
            )

    deploy = os.path.join(os.path.dirname(RELEASE), "deploy.sh")
    with open(deploy, encoding="utf-8") as f:
        deploy_text = f.read()
    for target in ("OPENCODE_PLUGIN_DIR", "OPENCODE_EXT_DIR"):
        if f'cp "$EXT_DIR/opencode/findSecguard.ts" "${target}/"' not in deploy_text:
            fail(
                f"deploy.sh does not install findSecguard.ts into {target} — every tool imports "
                "../findSecguard, so the plugin fails to resolve, OpenCode silently skips the whole "
                "plugin, and no commands/tools/agent appear"
            )

    print("  plugin packaging: uniform namespace + shim templates + bundled-bin resolution + validator agent")


def check_no_global_secguard_install():
    """Guard the no-multi-destination deployment rule (issues #294/#295).

    secguard is bundled into each agent plugin's bin/ and is never installed to
    ~/.local/bin, /usr/local/bin, or resolved from PATH. Every script that can
    deploy or resolve it is checked so the old defect cannot come back through a
    second, previously-missed path.
    """
    root = os.path.dirname(RELEASE)
    checks = [
        ("build.sh", ["INSTALL_DIR", "DO_INSTALL", 'cp "$OUTPUT" "$HOME/.local/bin"']),
        ("release/install.sh.tmpl", ["install_binary()", "BIN_DIR=", "sg_resolve_bin_dir"]),
        ("release/uninstall.sh", ["BIN_DIR=", "sg_resolve_bin_dir"]),
        ("release/lib.sh", ["sg_resolve_bin_dir", "sg_warn_stale_system_secguard", "sg_first_writable_path_dir"]),
        ("release/install-dsh.sh", ["must be on PATH"]),
        ("deploy.sh", ['BIN_DIR:-$HOME/.local/bin', "INSTALL_DIR"]),
    ]
    for rel, patterns in checks:
        path = os.path.join(root, rel)
        if not os.path.isfile(path):
            fail(f"{rel}: missing script — cannot verify the plugin-only binary rule")
        with open(path, encoding="utf-8") as f:
            text = f.read()
        for pattern in patterns:
            if pattern in text:
                fail(
                    f"{rel}: found forbidden global secguard install/resolution path {pattern!r} "
                    "(issues #294/#295: secguard must only live in each plugin's bin/)"
                )
    for rel in ("extension/shared/ci/github-pr.yml", "extension/shared/ci/gitlab-mr.yml"):
        path = os.path.join(root, rel)
        with open(path, encoding="utf-8") as f:
            text = f.read()
        for pattern in ("/usr/local/bin", "~/.local/bin", ".local/bin/secguard"):
            if pattern in text:
                fail(f"{rel}: CI must run its downloaded binary by path, not install it to {pattern}")
    print("  binary deployment: plugin-only, no ~/.local/bin or /usr/local/bin installs")


def check_validation_policy():
    """Guard the accuracy/performance default: full-coverage validation, never a
    user-chosen 40-finding budget. Performance is solved by parallel validator
    slices, not by dropping rows."""
    ci = read("shared/command-instructions.md")
    body = read("shared/agent-body.md")
    tool = read("opencode/tools/secguard_validate.ts")
    validator = read("shared/validator-body.md")

    for forbidden in (
        "only when the user explicitly requests full validation",
        "bounded high-risk-first policy",
        "about 40 total",
        "~40 budget",
        "bounded **Step 5.5**",
    ):
        if forbidden in ci or forbidden in body or forbidden in tool:
            fail(f"validation policy regressed: found forbidden user-budget text {forbidden!r}")

    for required in (
        "default: full coverage",
        "security-validator",
        "VALIDATION_BATCH_SIZE",
        "VALIDATION_MAX_WAVES",
        "include-validated",
    ):
        if required not in ci:
            fail(f"command-instructions.md: full-coverage parallel validation missing {required!r}")
    if "default FULL coverage" not in body:
        fail("agent-body.md: must keep the default full-coverage Step 5.5 statement")
    if "include_validated" not in tool or "offset" not in tool:
        fail("secguard_validate.ts: one-shot validator slicing missing offset/include_validated")
    for required in ("include_validated", "offset", "repo_greps: 0", "secguard_validate"):
        if required not in validator:
            fail(f"shared/validator-body.md: blind validator contract missing {required!r}")
    print("  validation policy: full coverage by default, parallel slices, no user-selected 40-row budget")



def check_verifier_coverage():
    """Guard the #375 verifier improvements: AST/CFG facts instead of text
    heuristics, the expanded constraint kinds, and authoritative fact binding."""
    root = os.path.dirname(RELEASE)
    with open(os.path.join(root, "sgre", "internal", "verify", "verifier.go"), encoding="utf-8") as f:
        verifier = f.read()
    with open(os.path.join(root, "sgre", "internal", "verify", "facts.go"), encoding="utf-8") as f:
        facts = f.read()
    with open(os.path.join(root, "sgre", "internal", "verify", "seed_event.go"), encoding="utf-8") as f:
        seed_event = f.read()
    with open(os.path.join(root, "sgre", "internal", "verify", "lifetime.go"), encoding="utf-8") as f:
        lifetime = f.read()
    with open(os.path.join(root, "sgre", "internal", "verify", "deadlock.go"), encoding="utf-8") as f:
        deadlock = f.read()
    with open(os.path.join(root, "sgre", "internal", "verify", "format_string.go"), encoding="utf-8") as f:
        format_string = f.read()
    with open(os.path.join(root, "sgre", "internal", "verify", "hardcoded_secret.go"), encoding="utf-8") as f:
        hardcoded_secret = f.read()
    with open(os.path.join(root, "sgre", "internal", "verify", "stack_escape.go"), encoding="utf-8") as f:
        stack_escape = f.read()
    with open(os.path.join(root, "sgre", "internal", "verify", "invalid_free.go"), encoding="utf-8") as f:
        invalid_free = f.read()
    with open(os.path.join(root, "sgre", "internal", "verify", "path_traversal.go"), encoding="utf-8") as f:
        path_traversal = f.read()
    with open(os.path.join(root, "sgre", "internal", "verify", "race.go"), encoding="utf-8") as f:
        race = f.read()
    with open(os.path.join(root, "sgre", "internal", "verify", "expression_witness.go"), encoding="utf-8") as f:
        expression_witness = f.read()
    with open(os.path.join(root, "sgre", "internal", "verify", "leak.go"), encoding="utf-8") as f:
        leak = f.read()
    with open(os.path.join(root, "sgre", "internal", "verify", "uninit.go"), encoding="utf-8") as f:
        uninit = f.read()
    for forbidden in ("func isNullGuard", "func pointerLike", "func reachesBySourceOrder", "func reassigns(", "func arrayCapacity(", "func identifierWord", "func functionSource", "arrayIndexRe"):
        if forbidden in verifier:
            fail(f"verifier.go: text-heuristic function {forbidden!r} regressed (issue #375)")
    for required in ("functionVariableType", "guardBranchProtects", "statementReassigns",
                     "checkDivideByZero", "arrayCapacityForTarget", "planner.RangeAt", "out-of-bounds",
                     "checkSeedEvent", "seed_event", "checkLifetimeReachability", "lifetime_reachability",
                     "checkDeadlockCycle", "deadlock_cycle", "checkFormatString", "format_string_arg",
                     "checkHardcodedSecret", "hardcoded_secret_literal",
                     "checkStackAddressEscape", "stack_escape_source",
                     "checkInvalidFree", "invalid_free_call",
                     "checkPathTraversal", "path_traversal_arg",
                     "checkRaceSharedAccess", "race_shared_access",
                     "checkEventExpression", "event_expression", "checkLeakPath", "leak_path",
                     "checkUninitUse", "uninit_use"):
        if required not in verifier + seed_event + lifetime + deadlock + format_string + hardcoded_secret + stack_escape + invalid_free + path_traversal + race + expression_witness + leak + uninit:
            fail(f"verifier: missing #375 verifier capability {required!r}")
    for required in ("bindVerdictFact", "bindGraphEdge", "bindProgramEntity", "evidence_fact"):
        if required not in facts:
            fail(f"facts.go: missing #375 authoritative-fact binding {required!r}")
    verify_tool = read("opencode/tools/secguard_verify.ts")
    validator = read("shared/validator-body.md")
    for required in ("program_entities", "supporting_evidence", "edge_type:id"):
        if required not in verify_tool or required not in validator:
            fail(f"#375 AI claim contract missing {required!r} in secguard_verify.ts or validator-body.md")
    print("  verifier coverage: AST/CFG heuristics, OOB+divide constraints, authoritative provenance binding")

def check_tool_arg_passing():
    """Guard the Bun.$ pre-joined-flag bug class.

    Bun.$ does NOT word-split its ${...} interpolations, so a flag built as ONE
    template literal with a leading space (` --type ${x}`) becomes ONE argv
    element. The CLI's flag parser matches `--type` / `--type=` only, so the
    leading-space element matches neither and the filter is silently dropped —
    the caller gets an unfiltered dump instead of its own scoped page (the
    secguard_review --type/--scan-id/--limit outage). Optional flags must be
    pushed as separate array elements, never pre-joined into a string.
    """
    for fn in sorted(os.listdir(os.path.join(EXT, "opencode", "tools"))):
        if not fn.endswith(".ts"):
            continue
        text = read(f"opencode/tools/{fn}")
        for i, line in enumerate(text.splitlines(), 1):
            if line.lstrip().startswith("//"):
                continue
            if re.search(r"[`\"][ ]--", line):
                fail(
                    f"opencode/tools/{fn}:{i}: flag string built with a leading space "
                    f"(Bun.$ passes it as ONE argv element, silently dropping the filter); "
                    f"push each optional flag as a separate array element"
                )
    print("  tool arg passing: no pre-joined leading-space flags in Bun.$ templates")


def check_hint_tokens():
    """Guard the hint token registry (Evidence Contract v2 single source).

    The _index.md legend, the per-candidate "## Pipeline Tokens" section and
    every extension document's token references hang off ONE registry:
    sgre/internal/planner/hint_tokens.go. A deleted or hollowed-out registry
    would silently render empty legends everywhere, so guard its presence
    and size here. The vocabulary itself (every emitted/documented token is
    registered) is guarded by the Go test suite
    (internal/planner/zz_hint_protocol_guard_test.go) — this check only
    fails fast at release time when the file is gone or gutted.
    """
    repo = os.path.dirname(EXT)
    path = os.path.join(repo, "sgre", "internal", "planner", "hint_tokens.go")
    if not os.path.isfile(path):
        fail("sgre/internal/planner/hint_tokens.go missing — the hint token registry is the single source for every rendered legend")
    with open(path, encoding="utf-8") as f:
        text = f.read()
    count = len(re.findall(r"\{Key: \"", text))
    if count < 25:
        fail(f"hint token registry has only {count} entries (< 25) — gutted? Each removed token breaks the generated legend and the per-candidate annotations")
    print(f"  hint tokens: registry present with {count} entries (vocabulary guarded by Go tests)")


def check_ci_templates():
    """Guard the delivered CI template trio (GAP-12). They ship with the release
    package (build-packages.sh) and are NOT auto-installed, so a missing file
    means the package silently lost a deliverable (the v0.5.4 tools-not-registered
    accident class)."""
    ci = os.path.join(EXT, "shared", "ci")
    for name in ("github-pr.yml", "gitlab-mr.yml", "README.md"):
        if not os.path.isfile(os.path.join(ci, name)):
            fail(f"extension/shared/ci/{name} missing — the CI template trio must ship with the release package")
    print("  ci templates: github-pr.yml + gitlab-mr.yml + README.md present")


def check_writeback_contract():
    """Guard the single write-back contract (the v0.12.x drift class):
      - settlement files on disk are BARE JSON (the chat message may be fenced,
        the file may not — the Go parser used to reject the documented shape)
      - every dismissed verdict is persisted to candidate_verdicts (the old
        "skip the write when zero confirmed" wording made an all-dismissed
        range indistinguishable from a never-run range)
      - the audit terminal gate and its --allow-partial escape hatch stay
        documented, so an unfinished AI stage can never read as complete
    """
    agent = read("shared/agent-body.md")
    ci = read("shared/command-instructions.md")
    banned = [
        ("agent-body.md", agent, "write the SAME fenced JSON"),
        ("agent-body.md", agent, "Zero-confirmed shard: skip the write"),
        ("agent-body.md", agent, "NOT persisted — your reasoning stays"),
        ("command-instructions.md", ci, "Zero-confirmed shard: skip the write"),
        ("command-instructions.md", ci, "Dismissed candidates are not written in any batch"),
        ("command-instructions.md", ci, "skip the write entirely"),
        ("command-instructions.md", ci, "Dismissed count is not persisted"),
    ]
    for name, text, phrase in banned:
        if phrase in text:
            fail(f"{name} reintroduces the retired write-back wording: {phrase!r} — see docs/kimi3.1方案检视与改建建议.md (C-01/C-02)")
    required = [
        ("agent-body.md", agent, "BARE JSON"),
        ("agent-body.md", agent, "candidate_verdicts"),
        ("command-instructions.md", ci, "candidate_verdicts"),
        ("command-instructions.md", ci, "--allow-partial"),
        ("command-instructions.md", ci, "uncovered_ranges"),
    ]
    for name, text, phrase in required:
        if phrase not in text:
            fail(f"{name} is missing the required contract marker {phrase!r} (bare-JSON settlements, dismissed ledger, audit gate)")
    print("  write-back contract: bare-JSON settlements + dismissed ledger + audit gate documented")


def check_mcp_contract():
    """Guard the MCP<->CLI contract (the v0.12.x wrapper drift class):
      - secguard_report: vuln_type passthrough (multi-CWE attribution), explicit
        audit/complete_type/stats actions (the tool-only host can finalize),
        dismissed_written/failed_details in the response, cliErrorJSON (partial
        results survive a non-zero exit), db_path override
      - secguard_scan: type filter, timeout with subprocess kill, full envelope
        (index_summary/completion_state)
      - secguard_status: release/fail-claim lifecycle + busy-vs-not-found error
        classification (a busy lock must never read as 'rescan')
      - no withTimeout( helper left: a bare Promise.race rejected the caller
        while the CLI kept committing (outcome split); withKill is required
    """
    report = read("opencode/tools/secguard_report.ts")
    scan = read("opencode/tools/secguard_scan.ts")
    status = read("opencode/tools/secguard_status.ts")
    review = read("opencode/tools/secguard_review.ts")
    required = [
        ("secguard_report.ts", report, "vuln_type"),
        ("secguard_report.ts", report, "db_path"),
        ("secguard_report.ts", report, "complete_type"),
        ("secguard_report.ts", report, "dismissed_written"),
        ("secguard_report.ts", report, "failed_details"),
        ("secguard_report.ts", report, "cliErrorJSON"),
        ("secguard_report.ts", report, "allow_partial"),
        ("secguard_scan.ts", scan, "types"),
        ("secguard_scan.ts", scan, "timeout_ms"),
        ("secguard_scan.ts", scan, "index_summary"),
        ("secguard_scan.ts", scan, "completion_state"),
        ("secguard_status.ts", status, "release_claim"),
        ("secguard_status.ts", status, "fail_claim"),
        ("secguard_status.ts", status, "busy"),
    ]
    for name, text, marker in required:
        if marker not in text:
            fail(f"{name} is missing the MCP contract marker {marker!r} — see docs/kimi3.1方案检视与改建建议.md (M-01/M-02/M-05/M-06)")
    for name, text in [("secguard_report.ts", report), ("secguard_scan.ts", scan), ("secguard_review.ts", review)]:
        if "withTimeout(" in text:
            fail(f"{name} still uses withTimeout( — a bare Promise.race leaves the CLI running after caller failure; use withKill (subprocess terminated on timeout)")
        if "withKill(" not in text:
            fail(f"{name} is missing withKill( — every long CLI call must be bounded AND terminated on timeout (M-04)")
    if "summary: tool.schema\n            .string()\n            .describe(" in report:
        fail("secguard_report.ts summary must be .optional() — a compliant dismissed row carries only reasoning (M-02)")
    print("  mcp contract: vuln_type/db_path/audit actions/kill-on-timeout/error classification present")


def main():
    check_turn_budget()
    check_tools()
    check_agent_permissions()
    check_tool_arg_passing()
    check_skills()
    check_dsh_preset()
    check_plugin_packaging()
    check_no_global_secguard_install()
    check_validation_policy()
    check_verifier_coverage()
    check_hint_tokens()
    check_ci_templates()
    check_writeback_contract()
    check_mcp_contract()
    print("Extension consistency check passed.")


if __name__ == "__main__":
    main()
