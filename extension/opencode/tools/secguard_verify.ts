import { tool } from "@opencode-ai/plugin"
import path from "path"
import fs from "fs"
import os from "os"
import { findSecguard } from "../findSecguard"
import { randomUUID } from "crypto"


// withKill bounds a subprocess wait AND terminates the child on expiry so a
// killed verify cannot keep writing after the caller saw failure.
async function withKill(proc: { text(): Promise<string>, kill(): void }, ms: number, label: string): Promise<string> {
  const timer = setTimeout(() => { try { proc.kill() } catch { /* already exited */ } }, ms)
  try {
    return await proc.text()
  } catch (e: any) {
    throw new Error(`${label} outcome_unknown after ${ms}ms (subprocess killed; check verification_results in the DB before retrying): ${e?.message || e}`)
  } finally {
    clearTimeout(timer)
  }
}


export default tool({
  description:
    "Submit structured defect Claims to the deterministic Independent Verification Kernel (LLM-free, Shadow Mode — it never changes validation_status or the strict export gate). A Claim states WHAT the program facts are (target file/function/line/variable/statement, optional counterevidence guards, buffer capacity_ref/index_expr); the verifier re-derives every fact from the SGRE index and real source and REFUSES fabricated assertions. Stance orients the verdict: 'defect_present' (you assert the defect EXISTS — the default) or 'defect_absent' (you assert it does not, e.g. a dismissal by a guard). Read results by finding_direction, NEVER by state alone: supports_finding = the verdict leans true-positive, against_finding = leans false-positive, inconclusive = UNKNOWN/UNSUPPORTED/ERROR. VERIFIED/REFUTED mean the CLAIM's position was upheld/overturned, not 'the finding is real/fake'. Results are persisted idempotently to verification_results (keyed by claim_id). Use scan_id instead of claims to run a fact-level drift pass over a scan's confirmed findings.",
  args: {
    claims: tool.schema
      .string()
      .optional()
      .describe(
        "JSON claim or claims array to verify. Required fields per claim: claim_id, vuln_type, target{file,function,line,variable[,statement]}. Optional: stance ('defect_present'|'defect_absent'), finding_id, counterevidence[{kind:'guard',file,line,variable}], capacity_ref{file,line}+index_expr (buffer-overflow/out-of-bounds), program_entities[{kind:'function'|'variable'|'event'|'graph_edge',id,name}], supporting_evidence[{kind:'verdict_fact'|'graph_edge'|'macro'|'field'|'global_array',ref,provenance}]. Provenance is now bound to authoritative facts: verdict_fact refs must match the finding_id's persisted auto-confirm facts (finding file/line must match target); graph_edge refs use edge_type:id or numeric id and must exist; macro/field/global_array refs must resolve in the source/index. Fabricated refs/entities fail. divide-by-zero uses the pipeline range engine; buffer-overflow/out-of-bounds use constant index vs capacity; use-after-free/double-free use CFG free/use and free/free reachability; deadlock checks the persisted LOCK_ORDER cycle; format-string checks the non-literal format argument; hardcoded-secret checks the literal; stack-address-escape checks the escaping local expression; invalid-free checks the deallocator argument base; path-traversal checks the path/mode argument; shared-data race checks GLOBAL_ACCESS; expression-bearing types re-resolve their event expression in the AST; definite leak events re-check a release-free CFG path. Every registered type now has a dedicated check; unsupported event categories fall back to seed-event binding at the target line.",
      ),
    scan_id: tool.schema
      .string()
      .optional()
      .describe("Verify all confirmed findings of this scan (auto-generated fact-level claims: file/function/variable/line/statement re-checked against the live tree). Use for a drift/staleness pass."),
    no_write: tool.schema
      .boolean()
      .optional()
      .describe("Skip persisting results into verification_results (stdout only). Omit to persist (default, idempotent on claim_id)."),
    db_path: tool.schema
      .string()
      .optional()
      .describe("Path to sgre.db; omit for <workdir>/.codeagent/secguard-clang/.sgre/sgre.db."),
  },
  async execute(args, context) {
    let workDir = context.directory || context.worktree || "."
    if (workDir === "/") workDir = "."
    const secguardBin = findSecguard(context)
    const dbPath = args.db_path || path.join(workDir, ".codeagent", "secguard-clang", ".sgre", "sgre.db")

    if (!args.claims && !args.scan_id) {
      return JSON.stringify({ error: "provide `claims` (JSON string) or `scan_id`" }, null, 2)
    }

    // Optional flags are pushed as SEPARATE argv elements (array interpolation);
    // a flag joined into one string with a leading space is passed by Bun.$ as a
    // SINGLE argv element and the CLI's flag parser would silently drop it.
    const cmd = [secguardBin, "verify", "--db", dbPath]
    if (args.no_write) cmd.push("--no-write")

    let tmpFile: string | undefined
    try {
      if (args.claims !== undefined) {
        // Validate the JSON locally so a malformed claim fails here, not as a
        // CLI parse error the agent cannot attribute.
        try {
          JSON.parse(args.claims)
        } catch (e: any) {
          return JSON.stringify({ error: `claims is not valid JSON: ${e?.message || e}` }, null, 2)
        }
        tmpFile = path.join(os.tmpdir(), `secguard-claim-${randomUUID()}.json`)
        fs.writeFileSync(tmpFile, args.claims, "utf8")
        cmd.push("--claim", tmpFile)
      } else {
        cmd.push("--scan-id", args.scan_id!)
      }

      const proc = Bun.$`${cmd}`.cwd(workDir).quiet()
      const out = await withKill(proc, 60_000, "secguard verify")
      return out.trim()
    } catch (e: any) {
      const err = e?.stderr?.toString()?.trim() || e?.message || String(e)
      return JSON.stringify({ error: err, db_path: dbPath }, null, 2)
    } finally {
      if (tmpFile) {
        try { fs.unlinkSync(tmpFile) } catch { /* already removed */ }
      }
    }
  },
})