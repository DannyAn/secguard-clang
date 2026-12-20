import { type Plugin } from "@opencode-ai/plugin"
import path from "path"
import fs from "fs"

// The secguard_* tools live in tools/*.ts and MUST be registered here via the
// plugin's `tool` hook — the fork's extensions/ loader loads THIS file (referenced
// by opencode.json `plugin: ["secguard-context"]`) and does NOT auto-discover
// tools/*.ts. Do NOT relocate this registration to index.ts: the fork does not
// load the v2 {id,server} default export the way upstream OpenCode does.
import secguard_scan from "../tools/secguard_scan"
import secguard_index from "../tools/secguard_index"
import secguard_plan from "../tools/secguard_plan"
import secguard_report from "../tools/secguard_report"
import secguard_review from "../tools/secguard_review"
import secguard_validate from "../tools/secguard_validate"
import secguard_status from "../tools/secguard_status"
import secguard_db from "../tools/secguard_db"
import secguard_def from "../tools/secguard_def"
import secguard_schema from "../tools/secguard_schema"
import secguard_types from "../tools/secguard_types"
import secguard_metrics from "../tools/secguard_metrics"
import secguard_finalize from "../tools/secguard_finalize"
import secguard_verify from "../tools/secguard_verify"

// KEEP IN SYNC with opencode/index.ts — the two OpenCode hosts share this
// context-enhancement logic (resolveWorkDir + tool.execute.before + file.edited
// event). Change it in both places.
function resolveWorkDir(context: { worktree?: string, directory?: string }): string {
  let dir = context.directory || context.worktree || "."
  if (dir === "/") dir = "."
  return dir
}

export const SecGuardContextPlugin: Plugin = async ({
  client,
  directory,
  worktree,
}) => {
  return {
    tool: {
      secguard_scan,
      secguard_index,
      secguard_plan,
      secguard_report,
      secguard_review,
      secguard_validate,
      secguard_status,
      secguard_db,
      secguard_def,
      secguard_schema,
      secguard_types,
      secguard_metrics,
      secguard_finalize,
      secguard_verify,
    },

    "tool.execute.before": async (input, output) => {
      if (input.tool?.startsWith("secguard_")) {
        const dir = resolveWorkDir({ worktree, directory })
        if (input.tool === "secguard_scan" || input.tool === "secguard_index") {
          if (!output.args) output.args = {}
          if (!output.args.path) {
            output.args.path = dir
          }
        }
      }
    },

    event: async ({ event }) => {
      if (event.type === "file.edited") {
        const dir = resolveWorkDir({ worktree, directory })
        const dbPath = path.join(dir, ".codeagent", "secguard-clang", ".sgre", "sgre.db")
        if (fs.existsSync(dbPath)) {
          try {
            await client.app.log(
              "SecGuard index may be stale — source file was edited. Re-run /secguard to refresh."
            )
          } catch {}
        }
      }
    },
  }
}
