import { tool } from "@opencode-ai/plugin"
import path from "path"
import { findSecguard } from "../findSecguard"


export default tool({
  description:
    "Read SecGuard scan-level performance and convergence metrics from the local database: per-phase durations (index/graph/detectors/convergence/report), raw->converged candidate reduction, report + evidence size, and an estimated AI-input token count (bytes ÷ 4). duration_ms/duration_sec is the AUTOMATED-ANALYSIS wall clock only (index+graph+detectors+convergence+auto-confirm) and EXCLUDES the AI Agent classification stage; end_to_end_ms/end_to_end_sec is the full duration_ms + ai_duration_ms (automated analysis + AI classification), so present THAT as the end-to-end figure, never duration_ms alone. With all=true, lists the most recent runs newest-first. Read-only — it never writes or re-scans. Use it to answer 'how long did the automated analysis take' or 'how much context/cost did this scan consume'.",
  args: {
    all: tool.schema
      .boolean()
      .optional()
      .describe("List recent runs (newest first) instead of just the latest scan."),
    db_path: tool.schema
      .string()
      .optional()
      .describe("Path to sgre.db; omit for <workdir>/.codeagent/secguard-clang/.sgre/sgre.db. Pass the scan's DB when your working directory is not the project root."),
  },
  async execute(args, context) {
    let workDir = context.directory || context.worktree || "."
    if (workDir === "/") workDir = "."
    const secguardBin = findSecguard(context)
    const dbPath = args.db_path || path.join(workDir, ".codeagent", "secguard-clang", ".sgre", "sgre.db")

    try {
      const cmd = args.all
        ? Bun.$`${secguardBin} metrics --all --db ${dbPath}`
        : Bun.$`${secguardBin} metrics --db ${dbPath}`
      const result = await cmd.cwd(workDir).quiet().text()
      return result.trim()
    } catch (e: any) {
      const err = e?.stderr?.toString()?.trim() || e?.message || String(e)
      return JSON.stringify(
        {
          error: err,
          message:
            "No scan metrics found or secguard is unavailable. Run secguard_scan first to record metrics.",
          db_path: dbPath,
        },
        null,
        2,
      )
    }
  },
})
