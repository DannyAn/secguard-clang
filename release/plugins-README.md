# SecGuard-Clang 插件包

SecGuard 面向 AI Agent Market 的插件发布包。每次发布产出两个 zip：

- `secguard-<version>.zip` —— 统一一键安装包（直接下载跑 `install.sh`）。
- `secguard-clang-plugins-<version>.zip` —— **插件聚合包，内含 4 个逐平台 zip**（一次下载取全部平台）。

## 逐平台插件 zip（上传 Market「extension 发布入口」用）

解压聚合包后得到 4 个逐平台 zip。每个 zip 顶层是插件安装名 `secguard-clang/`（Market 据此
把插件装到 `plugins/` 或 `extensions/` 下），manifest 都在 `secguard-clang/` 内、可直接上传：

| 文件 | 平台 |
|------|------|
| `secguard-clang-opencode-<version>.zip` | OpenCode 官方 |
| `secguard-clang-opencode-nga-<version>.zip` | OpenCode 开源分支（定制版） |
| `secguard-clang-claude-code-<version>.zip` | Claude Code 官方 |
| `secguard-clang-claude-cac-<version>.zip` | Claude Code 开源分支（定制版 CAC） |

每个 zip 自包含：平台原生 plugin 清单（`.cac-plugin/` / `.claude-plugin/` / `package.json`）
+ 22 个 skills + `bin/secguard` 调度 shim + 5 个 OS×架构二进制（darwin/linux/windows ×
amd64/arm64）。定制版（claude-cac / opencode-nga）另带 `codeagent-extension.json`
（CodeAgent 扩展清单）；官方版不带。

**发布流程（以 claude-cac 为例）**：

1. 解压聚合包，取 `secguard-clang-claude-cac-<version>.zip`。
2. 在 AI Agent Market 发布入口选择「extension」类型，上传该 zip。
3. 满足入口校验后发布成功。
4. 目标机器（Linux x86_64 / arm64 均可）进入 AI Agent 的 TUI，用 extension/plugin 命令安装该插件名 + 版本。
5. 重启 TUI，插件被识别后输入命令执行：
   - Claude Code / CAC：`/secguard-clang:secguard`
   - OpenCode：`/secguard-clang/secguard`

## 二进制解析（仅插件目录）

- **OpenCode / OpenCode-NGA**：工具只使用插件内嵌 `bin/` 的
  `secguard-<os>-<arch>[.exe]`；缺失时直接报错，不回退 PATH（避免旧版全局二进制遮蔽）。
- **Claude Code / CAC**：插件内嵌 `bin/`；`/secguard` 命令与 agent 通过
  `${CLAUDE_PLUGIN_ROOT}/bin` 解析，不依赖全局 PATH。
- **DSH**：preset 安装时把二进制内置到 `${DSH_HOME}/.agent-presets/secguard-clang/bin/`，
  agent 指令使用该绝对路径，不依赖 PATH。

`secguard` 永远不会被安装到 `~/.local/bin` 或 `/usr/local/bin`。需要独立 CLI 时，直接运行
发行包根目录或仓库 `bin/` 里的二进制。

## 独立验证（Step 5.5）

- 默认**全量独立验证**，不提供固定 40 条预算，也不把“是否全量”交给用户选择。
- **OpenCode / OpenCode-NGA**：使用独立的 `security-validator` 子代理；按稳定的 all-confirmed
  列表 `offset/limit` 切片（默认 20 条/片）并行验证。高危行永远全部覆盖；只有总确认数超过
  `host_max × 4 × 20` 的容量时，才自动 defer 中低危并在报告里列出数量与严重度。
- **Claude Code / CAC**：同一 `security-validator` 子代理，通过 CLI 写入 `--validate-json`。
- **DSH**：preset 内做全量独立验证（本轮尚未并行化 DSH 的 validator 子代理）。
- 最终 `--output-mode strict` 只导出 validation-confirmed；rejected/deferred 在
  `validation` 计数与最终报告观察项中显式呈现。
- 机器约束覆盖（#375）：null guard 支配与安全分支极性、path-sensitive null 可达性、
  buffer/out-of-bounds 常量边界、divide-by-zero 的区间分析、use-after-free/double-free 的
  free/use 与 free/free CFG 可达性、deadlock 的 LOCK_ORDER 环、format-string 的非字面量
  格式参数、hardcoded-secret 的字面量；provenance 绑定到持久化 verdict facts / SGRE graph /
  macro / field / global_array。所有 32 个注册类型现在都有独立 verifier 检查；无法独立重算的事件类别回退到
  target line 的 detector seed event 绑定。

## 校验

- 聚合包内 `manifest.json` 记录每个逐平台 zip 的 sha256。
- `SHA256SUMS` + 各 zip 的 `.sha256`。
- 逐平台 zip 内 `bin/secguard --version` 输出包版本号。
