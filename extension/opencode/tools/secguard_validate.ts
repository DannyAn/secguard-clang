import { tool } from "@opencode-ai/plugin"
import path from "path"
import fs from "fs"
import { findSecguard } from "../findSecguard"
import { randomUUID } from "crypto"

// withKill bounds a subprocess wait AND terminates the child on expiry: a bare
// Promise.race rejected the caller while the CLI kept running (and could still
// commit), splitting "caller saw failure" from "DB says success".
async function withKill(proc: { text(): Promise<string>, kill(): void }, ms: number, label: string): Promise<string> {
  const timer = setTimeout(() => { try { proc.kill() } catch { /* already exited */ } }, ms)
  try {
    return await proc.text()
  } catch (e: any) {
    const err: any = new Error(`${label} outcome_unknown after ${ms}ms (subprocess killed; query the DB before retrying): ${e?.message || e}`)
    err.stdout = e?.stdout
    err.stderr = e?.stderr
    err.exitCode = e?.exitCode
    throw err
  } finally {
    clearTimeout(timer)
  }
}


export default tool({
  description:
    "Independent finding validation (Step 5.5 'AI 研判兜底' of command-instructions.md): validations=[...] maps to `report --validate-json` in ONE idempotent batch. validation_status 'confirmed' gates the finding into the final confirmed export under --output-mode strict/balanced; 'rejected' marks it a proven false positive; 'uncertain'/'needs_evidence'/'review_error' defer it (never treated as confirmed). With no validations, the tool lists confirmed findings (machine auto-confirmed AND AI triage-confirmed) via `report --list-validation` — every row carries severity + location identity + raw enclosing-function source (no first-round summary/reasoning, no hint/facts), so the validator cannot re-walk the triage's evidence and must derive its own hypothesis from the source. Default selection is awaiting-validation rows; pass include_validated=true with offset+limit for the stable all-confirmed paging set used by parallel validators. The response includes total/offset/limit/count. On OpenCode/OpenCode-NGA use THIS tool for both listing and writing Step 5.5 verdicts; do NOT shell out to `secguard report --validate-json` (PATH may point at a stale binary). Rows are severity-ordered (critical→high→medium→low).",
  args: {
    scan_id: tool.schema
      .string()
      .optional()
      .describe("Scan ID. Defaults to the latest scan when omitted."),
    limit: tool.schema
      .number()
      .optional()
      .describe("Page size for the list operation (0 = no cap). Validators receive one offset/limit slice."),
    offset: tool.schema
      .number()
      .optional()
      .describe("Zero-based offset into the stable severity-ordered list. Use with limit for parallel validator slices."),
    include_validated: tool.schema
      .boolean()
      .optional()
      .describe("List all confirmed findings, including rows already validated. Required for stable parallel offset paging while validators write."),
    db_path: tool.schema
      .string()
      .optional()
      .describe("Absolute path to sgre.db (overrides the cwd-derived path)."),
    list_validation: tool.schema
      .boolean()
      .optional()
      .describe("List the confirmed findings awaiting independent validation instead of writing verdicts."),
    validations: tool.schema
      .array(
        tool.schema.object({
          id: tool.schema.number().describe("Finding id from the Step 5.5 listing (report --list-validation)"),
          validation_status: tool.schema
            .string()
            .describe("confirmed | rejected | uncertain | needs_evidence | review_error"),
          validation_reasoning: tool.schema
            .string()
            .describe("Source-grounded reason (cite file:line)"),
        })
      )
      .optional()
      .describe("Independent validation verdicts to write back in one batch."),
  },
  async execute(args, context) {
    let workDir = context.directory || context.worktree || "."
    if (workDir === "/") workDir = "."
    const secguardBin = findSecguard(context)
    const sgreDir = path.join(workDir, ".codeagent", "secguard-clang", ".sgre")
    if (!fs.existsSync(sgreDir)) fs.mkdirSync(sgreDir, { recursive: true })
    const dbPath = args.db_path || path.join(sgreDir, "sgre.db")

    // Write path: validations -> --validate-json (one batch subprocess).
    if (!args.list_validation && args.validations && args.validations.length > 0) {
      const tmpDir = path.join(sgreDir, ".tmp")
      if (!fs.existsSync(tmpDir)) fs.mkdirSync(tmpDir, { recursive: true })
      const tmpFile = path.join(tmpDir, `validate-${randomUUID()}.json`)
      fs.writeFileSync(
        tmpFile,
        JSON.stringify(
          args.validations.map((v) => ({
            id: v.id,
            validation_status: v.validation_status,
            validation_reasoning: v.validation_reasoning || "",
          }))
        )
      )
      try {
        const out = (
          await withKill(
            Bun.$`${secguardBin} report --db ${dbPath} --validate-json ${tmpFile}`
              .cwd(workDir)
              .quiet(),
            60_000,
            "secguard report --validate-json"
          )
        ).trim()
        try {
          return JSON.stringify(JSON.parse(out), null, 2)
        } catch {
          return JSON.stringify({ status: "error", error: "unparseable --validate-json response", raw: out })
        }
      } catch (e: any) {
        const stdout = e?.stdout?.toString()?.trim() || ""
        if (stdout) {
          try {
            const parsed = JSON.parse(stdout)
            if (parsed && typeof parsed === "object" && typeof parsed.status === "string") {
              return JSON.stringify(parsed, null, 2)
            }
          } catch { /* fall through to the error envelope */ }
        }
        const msg = e?.stderr?.toString()?.trim() || e?.message || String(e)
        return JSON.stringify({ status: "error", error: `validation write failed: ${msg}` })
      } finally {
        try { fs.unlinkSync(tmpFile) } catch {}
      }
    }

    // List path (also the default when neither arg is set): --list-validation.
    const listCmd = [secguardBin, "report", "--db", dbPath, "--list-validation"]
    if (args.scan_id) listCmd.push("--scan-id", args.scan_id)
    if (args.limit && args.limit > 0) listCmd.push("--limit", String(args.limit))
    if (args.offset && args.offset > 0) listCmd.push("--offset", String(args.offset))
    if (args.include_validated) listCmd.push("--include-validated")
    try {
      const out = (
        await withKill(
          Bun.$`${listCmd}`
            .cwd(workDir)
            .quiet(),
          30_000,
          "secguard report --list-validation"
        )
      ).trim()
      try {
        return JSON.stringify(JSON.parse(out), null, 2)
      } catch {
        return JSON.stringify({ findings: [], error: "unparseable list response", raw: out })
      }
    } catch (e: any) {
      const msg = e?.stderr?.toString()?.trim() || e?.message || String(e)
      return JSON.stringify({ findings: [], error: msg })
    }
  },
})
