import { tool } from "@opencode-ai/plugin"
import { findSecguard } from "../findSecguard"


export default tool({
  description:
    "Discover the SecGuard database schema (column names and types for agent-queryable tables). Call this BEFORE secguard_db if you are unsure of column names — never guess. Agent-queryable tables: findings, scan_stats, scan_runs, scan_incomplete_tasks, files, functions. (The `schema` command also documents the security_events table for reference, but querying it is PROHIBITED — it holds raw pre-convergence candidates; use secguard_scan/secguard_plan for converged evidence. secguard_db rejects any query that references it.) Pass a table name for one table's schema, or omit for all tables plus example queries.",
  args: {
    table: tool.schema
      .string()
      .optional()
      .describe("Optional table name to get schema for one table (e.g. 'findings'). Omit for all tables."),
  },
  async execute(args, context) {
    let workDir = context.directory || context.worktree || "."
    if (workDir === "/") workDir = "."
    const secguardBin = findSecguard(context)

    try {
      const cmd = args.table
        ? Bun.$`${secguardBin} schema ${args.table}`
        : Bun.$`${secguardBin} schema`
      const result = await cmd.cwd(workDir).quiet().text()
      return result.trim()
    } catch (e: any) {
      const err = e?.stderr?.toString()?.trim() || e?.message || String(e)
      return JSON.stringify({ error: err }, null, 2)
    }
  },
})