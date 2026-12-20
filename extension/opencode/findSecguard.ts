import path from "path"
import fs from "fs"
import { fileURLToPath } from "url"

// findSecguard resolves the secguard binary the OpenCode tools must execute.
// It returns ONLY the plugin's own bundled binary — never a PATH `secguard` and
// never a repository-local `.opencode/bin/secguard`. A scanned untrusted
// repository could commit an executable at that path, and running it would turn
// a scan/status query into arbitrary code execution (issue #275 P0-2). A global
// PATH fallback is also forbidden: a stale global binary can shadow the plugin
// build and silently run the wrong version (issue #294/#295).
export function findSecguard(_context: { worktree?: string, directory?: string }): string {
  const pluginDir = path.dirname(fileURLToPath(import.meta.url))
  const os = process.platform === "win32" ? "windows" : process.platform === "darwin" ? "darwin" : "linux"
  const arch = process.arch === "x64" ? "amd64" : process.arch
  const bundled = path.join(pluginDir, "bin", `secguard-${os}-${arch}${os === "windows" ? ".exe" : ""}`)
  if (fs.existsSync(bundled)) return bundled
  throw new Error(
    `SecGuard plugin binary missing: ${bundled}. Reinstall the SecGuard plugin; secguard is never resolved from PATH.`
  )
}
