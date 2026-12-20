import { tool } from "@opencode-ai/plugin"
import path from "path"
import fs from "fs"
import { findSecguard } from "../findSecguard"


export default tool({
  description:
    "Index a C codebase into the SecGuard SQLite database (sgre.db). Parses all .c/.h files with tree-sitter, extracts functions, builds call graph and data flow graph, runs all security event detectors.",
  args: {
    path: tool.schema
      .string()
      .optional()
      .describe("Target path to index. Defaults to current workspace root."),
    db_path: tool.schema
      .string()
      .optional()
      .describe("Path to sgre.db; omit for <workdir>/.codeagent/secguard-clang/.sgre/sgre.db. Pass the scan's DB when your working directory is not the project root."),
  },
  async execute(args, context) {
    let workDir = context.directory || context.worktree || "."
    if (workDir === "/") workDir = "."
    const secguardBin = findSecguard(context)
    const targetPath = args.path || workDir
    const dbPath = args.db_path || path.join(workDir, ".codeagent", "secguard-clang", ".sgre", "sgre.db")
    if (!fs.existsSync(path.dirname(dbPath))) fs.mkdirSync(path.dirname(dbPath), { recursive: true })

    try {
      const result = await Bun.$`${secguardBin} index --db ${dbPath} ${targetPath}`
        .cwd(workDir)
        .quiet()
        .text()

      return result.trim()
    } catch (e: any) {
      const err = e?.stderr?.toString()?.trim() || e?.message || String(e)
      return JSON.stringify({ error: err, db_path: dbPath, target: targetPath }, null, 2)
    }
  },
})
