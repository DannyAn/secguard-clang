# SecGuard 快速开始

> AI 增强的 C 程序安全分析平台 — 4 层收敛管线 + AI Agent 推理

- [English README](README.md) · [中文 README](README-CN.md)
- 架构权威说明：[CLAUDE.md](CLAUDE.md)

## 1. 前置条件

| 依赖 | 最低版本 | 用途 |
|------|---------|------|
| Go | 1.25+ | 从源码构建 secguard 二进制 |
| CGo (C 编译器) | gcc/clang | tree-sitter-c 需要 CGo |
| SQLite | 内置 (modernc.org/sqlite) | 无需系统安装 |
| OpenCode / OpenCode-NGA / Claude Code / Claude CAC / DeepSeek Harness | 最新版 | AI Agent 交互（任选其一） |

> 使用发行包安装（见第 2 节）无需 Go 和 C 编译器。

检查环境：

```bash
go version          # 需要 1.25+
gcc --version       # 或 clang --version
```

## 2. 安装

### 2.1 从发行包安装（推荐）

```bash
curl -L https://github.com/DannyAn/secguard-clang/releases/latest/download/secguard-0.8.0.zip -o secguard.zip
unzip secguard.zip
./install.sh
secguard --version   # 输出: 0.8.0
```

`install.sh` 支持：

```bash
./install.sh --target opencode       # 只装 OpenCode
./install.sh --target opencode-nga   # 只装 OpenCode 开源分支
./install.sh --target claude-code    # 只装 Claude Code
./install.sh --target claude-cac     # 只装 Claude Code 开源分支（~/.cac/）
./install.sh --no-binary             # 只装扩展，跳过二进制
./install.sh --verify                # 安装后自检
./install.sh --uninstall --yes       # 卸载
```

### 2.2 从 AI Agent Market 安装（插件包）

每次发布还会产出 `secguard-clang-plugins-<version>.zip` —— **一个聚合包，内含 4 个逐平台
zip**。解压后把对应 zip 上传到 AI Agent Market 的「extension」发布入口即可（无需再手工打包）：

```bash
unzip secguard-clang-plugins-0.8.0.zip
# 以 Claude Code（CAC）为例：
#   上传 secguard-clang-claude-cac-0.8.0.zip 到市场「extension」入口
#   在目标机器进入 AI Agent TUI 安装后，输入 /secguard-clang:secguard 执行
```

四个逐平台 zip 分别是 `secguard-clang-opencode-<v>.zip`、
`secguard-clang-opencode-nga-<v>.zip`、`secguard-clang-claude-code-<v>.zip`、
`secguard-clang-claude-cac-<v>.zip`，每个都带 24 个 skills、`bin/secguard` 调度 shim 和
全部 5 个 OS×架构二进制，manifest 位于 zip 根。详见 `release/plugins-README.md`。

### 2.3 从源码构建（开发者）

```bash
git clone https://github.com/DannyAn/secguard-clang.git
cd secguard-clang

# 构建独立 CLI 二进制（不安装到 PATH）
./build.sh              # → bin/secguard

# 构建发行包
./build.sh --package
```

> `secguard` 二进制不安装到 `~/.local/bin` 等 PATH 目录；Agent 扩展各自在插件目录的
> `bin/` 下内置一份，运行时只从插件目录解析。

开发模式快速部署（构建 + 装到用户级配置目录）：

```bash
./deploy.sh                    # 构建二进制 + 安装全部平台扩展
./deploy.sh opencode           # 仅 OpenCode
./deploy.sh opencode-nga       # 仅 OpenCode 开源分支
./deploy.sh claude-code        # 仅 Claude Code
./deploy.sh claude-cac         # 仅 Claude Code 开源分支（~/.cac/）
./deploy.sh dsh                # 仅 DeepSeek Harness preset
./deploy.sh --no-binary        # 跳过二进制构建
```

### 2.4 DeepSeek Harness（DSH）

```bash
# 1) 先构建二进制（DSH preset 会把它内置到自己的 bin/，不依赖 PATH）
./build.sh

# 2) 安装 DSH preset（组合 + 24 个 skill + 内置 secguard → ~/.dsh/.agent-presets/secguard/）
./release/install-dsh.sh

# 3) 在 DSH 里选择「SecGuard 安全审计」preset，然后对话：
#    > 扫描 src/ 目录的安全漏洞
```

## 3. CLI 命令

| 命令 | 说明 |
|------|------|
| `secguard scan <path>` | 完整管线：索引 + 检测 + 收敛 + 报告（最常用） |
| `secguard diff [<base>]` | 只检视 git diff 的变更行（base 默认 `HEAD~1`） |
| `secguard pr` | 检视 PR/MR diff（base 取与 main/master 的 merge-base） |
| `secguard mr` | `pr` 的 GitLab 别名 |
| `secguard plan <vuln>` | 对单个漏洞类型运行收敛管线 |
| `secguard index <path>` | 仅索引（不跑检测器和收敛） |
| `secguard status` | 索引状态（文件数、函数数、陈旧度） |
| `secguard types` | 列出全部 24 种漏洞类型 + CWE |
| `secguard metrics` | 扫描性能与收敛指标 |
| `secguard schema [table]` | 查询表 schema（写 SQL 前用） |
| `secguard def <symbol>` | 按索引解析函数/宏/类型定义（替代全仓 grep） |
| `secguard report` | 输出全部 findings（JSON） |
| `secguard db <sql>` | 在 sgre.db 上执行 SQL（只读） |

全局选项：`--db <path>`（覆盖 DB 路径）、`--exclude <dirs>`（排除目录）、`--version`、`--help`

```bash
# 完整扫描
secguard scan ./my-project

# 指定数据库路径（避免污染默认库）
secguard scan ./my-project --db /tmp/my-analysis.db

# 只检视变更行（增量、大仓更快）
secguard diff HEAD~1
secguard pr

# 单独收敛某类漏洞
secguard plan null-deref
secguard plan buffer-overflow

# 查询结果
secguard report
```

默认数据库路径：`.codeagent/secguard-clang/.sgre/sgre.db`（相对启动目录）。`--db` 只决定数据库位置：扫描产物（`scans/`）始终留在启动目录的 `.codeagent` 树下；需要显式指定产物位置时用 `--output-dir`。

### 3.1 判断扫描成败（管道场景必读）

直接运行时退出码即结论：`0` = 扫描完成；`1` = 失败（错误返回或已恢复的 panic，scan.log 末行为 `scan finished ... exit_code=1`）；`2` = `--fail-on confirmed` CI 门禁触发（扫描本身是健康的）。

在管道里（`secguard scan ./src | tail -20`），shell 的 `$?` 是**最后一个命令**的退出码，不能反映扫描成败。请改用以下判据：

- **`scans/<scan-id>/scan.log`**：末行 `scan finished` 携带真实 `exit_code`；Go 运行时 `fatal error`（栈溢出/OOM）会原样出现在该日志中——它在任何处理逻辑运行之前就杀死进程。
- **`scans/<scan-id>/.failed`**：运行失败瞬间写入的标记文件；被运行时致命错误杀死的进程，其孤儿目录由下一次扫描的 stale sweep 补写该标记。
- **`scan_runs.completion_state`**：数据库中的 `complete` / `incomplete` / `limited` / `failed`（`secguard status` 可读）。任何非 `complete` 状态都应视为"本次扫描覆盖不可信"，不要用管道退出码猜测。

## 4. 在 AI Agent 中使用

安装后，在任一支持的 Agent（OpenCode / OpenCode-NGA / Claude Code / Claude CAC /
DeepSeek Harness）中直接对话：

```
> 扫描 src/ 目录的安全漏洞
> 看看有没有 null-deref, buffer-overflow 问题
```

### 4.1 OpenCode / Claude Code（斜杠命令）

```
# OpenCode（命名空间分隔符为 /）
/secguard-clang/secguard ./my-project      # 全量扫描
/secguard-clang/pr                         # 只检视 PR/MR 变更行
/secguard-clang/mr                         # /pr 的 GitLab 别名
/secguard-clang/diff HEAD~1                # 只检视任意 git diff
/secguard-clang/metrics                    # 扫描性能与收敛指标

# Claude Code / Claude CAC（命名空间分隔符为 :）
/secguard-clang:secguard ./my-project
/secguard-clang:pr
/secguard-clang:diff HEAD~1
```

触发 `security-auditor` 子代理执行完整流程：

```
secguard scan ./project → 收敛证据包 → 加载匹配 skill → 逐条分类
                       → confirmed / dismissed（二元裁决）→ 结果表格 + 修复建议
```

`security-auditor` 是 `mode: subagent`，不会通过自然语言自动触发，需用斜杠命令
（如 `/secguard-clang/secguard`）或 `@security-auditor` 显式调用。

### 4.2 DeepSeek Harness

在 DSH 里选择「SecGuard 安全审计」preset（persona = `dsh-persona`），直接对话即可，无需
接触 OpenCode / Claude Code。

## 5. 完整使用示例

```bash
# 命令行直接扫描基准集（用独立 DB，避免历史索引污染）
secguard scan ./examples/c-vuln-benchmark/src --db /tmp/sgbench.db

# 扫描只产出「未判定候选」；result.sarif 要等 AI 研判 + report --audit 之后才存在
secguard report --audit --scan-id <scan_id> \
    --output-dir examples/c-vuln-benchmark/.codeagent/secguard-clang/scans/<scan_id> \
    --db /tmp/sgbench.db

# 校验基准（ground truth 共 133 用例 · 覆盖 22/24 注册类型；recall/FP 由脚本按实扫 SARIF 输出，勿写死）
python3 examples/c-vuln-benchmark/scripts/validate-benchmark.py
python3 examples/c-vuln-benchmark/scripts/validate-benchmark.py --coverage   # 逐类型覆盖；argument-type / data-representation 目前零覆盖，故以非零退出
python3 examples/c-vuln-benchmark/scripts/validate-benchmark.py --selftest   # 标签映射完整性

# 在 OpenCode / Claude Code / DSH 中：
#   /secguard-clang/secguard ./examples/c-vuln-benchmark/src
```

## 6. 架构简述

```
C 源码
  ↓
Tree-sitter 解析 → AST
  ↓
Indexer → 程序语义图 (SQLite)
  ↓
32 个检测器 → 原始候选 (security_events)
  ↓
4 层收敛管线:
  L1: 可空源分析 (reaching-sources 数据流)
  L2: 调用可达性 (call graph)
  L3: 数据流验证 (CFG + guard)
  L4: 去重 + 风险排序
  ↓
少量高质量证据包
  ↓
AI Agent (security-auditor / DSH preset)
  ↓
分类: confirmed / dismissed（二元裁决）
  ↓
SARIF + Markdown 报告
```

## 7. 故障排除

### 7.1 `secguard` 命令不存在 / 版本不对

Agent 扩展不会把 `secguard` 安装到 PATH；每个插件自己的 `bin/` 下带一份，运行时只从
插件目录解析。请重新运行 `./deploy.sh <platform>` 或重新安装插件，不要用
`~/.local/bin/secguard` 兜底。若要使用独立 CLI，请直接运行仓库/发行包里的二进制
（例如 `./bin/secguard` 或包根目录的 `secguard-<os>-<arch>`），不要把它再复制到
`~/.local/bin` 或 `/usr/local/bin`。

### 7.2 构建失败：CGO 相关

```bash
CGO_ENABLED=1 go build -o bin/secguard ./cmd/secguard   # 从 sgre/ 目录

# 缺少 C 编译器：
# macOS:  xcode-select --install
# Ubuntu: sudo apt install gcc
```

### 7.3 构建失败：依赖问题

```bash
# 从 sgre/ 目录，无网络沙箱环境：
cd sgre
GONOSUMDB='*' GOFLAGS=-mod=mod go mod tidy
GONOSUMDB='*' GOFLAGS=-mod=mod CGO_ENABLED=1 go build -o ../bin/secguard ./cmd/secguard
```

### 7.4 `secguard scan` 报数据库错误

```json
{"error":"failed to open database: ..."}
```

原因通常是当前目录无写权限。解决：指定 `--db` 路径：

```bash
secguard scan ./my-project --db /tmp/sgre.db
```

### 7.5 OpenCode 中 `/secguard-clang/secguard` 命令不出现

```bash
# OpenCode（官方）：插件安装在 plugins/ 下
ls ~/.config/opencode/plugins/secguard-clang/commands/secguard.md
# OpenCode-NGA：扩展安装在 extensions/ 下
ls ~/.config/opencode/extensions/secguard-clang/commands/secguard.md
# 不存在则重新部署：./deploy.sh opencode   （或 ./deploy.sh opencode-nga）
```

### 7.6 `secguard report` 返回空数组

**预期行为**：`secguard scan` 产出证据包，findings 由 AI Agent 分类后写入。若未运行
AI Agent 分类，`secguard report` 返回 `[]`。

```
secguard scan → 证据包 → AI Agent 分类 → 写入 findings → secguard report
```

### 7.7 `secguard scan` 输出包含日志行

**设计行为**：日志输出到 stderr（NDJSON），JSON 结果输出到 stdout。

```bash
secguard scan ./src 2>/dev/null          # 仅 JSON
secguard scan ./src 1>results.json 2>logs.ndjson   # 分别保存
```

### 7.8 大仓库（1500+ 文件）OOM / 扫描很慢

先在项目 `.codeagent/secguard.toml` 中加一组保守预算，再按实测调整：

```toml
[scan]
memory_pressure_enabled = true
memory_high_watermark_mb = 26000
memory_low_watermark_mb = 20000

max_cached_trees = 1000
cfg_cache_max_entries = 1000
cfg_cache_max_total_nodes = 200000

go_mem_limit_mb = 24000
go_gc_percent = 50

# SQLite page cache / mmap（计入 cgroup，不受 go_mem_limit_mb 约束）
sqlite_cache_mb = 64
sqlite_mmap_mb = 256
```

- `max_cached_trees` 与 `cfg_cache_*` 必须一起调：CFG 条目会持有 AST 引用，只压 AST 会被 CFG 钉住。
- `go_mem_limit_mb` 只约束 Go heap，不约束 tree-sitter/SQLite 的 C 内存。
- 检测到 cgroup 内存上限时，`go_mem_limit_mb` 未设置会自动取上限的 85%，
  `memory_pressure_enabled=true` 且未设 high 水位会自动取 70%；显式配置仍然优先
  （更小的显式 `GOMEMLIMIT`/`go_mem_limit_mb` 不会被放大）。上限读取的是进程所在
  cgroup 路径（`/proc/self/cgroup`）及其祖先，取最小有限值。
- 先缩类型再排障：`secguard scan ./src <type>[,<type>...]` 只对给定类型跑 plan
  （index/graph/detector 仍全量；要省检测器阶段内存用 `[scan] skip_detectors`）。
  未知类型或全部被 `[disabled_types]` 关闭会直接报错，不会静默产出 0 候选的
  "complete" 扫描。
- 用 `GODEBUG=gctrace=1` 或 `secguard metrics` 判断峰值是 Go heap 还是 C 侧，再决定压哪组预算。

完整配置说明见 [docs/config.md](docs/config.md)。

## 8. 支持的漏洞类型（24 种）

完整列表见 [README-CN.md](README-CN.md) 或 `secguard types`：

`null-deref` · `buffer-overflow` · `out-of-bounds` · `memory-leak` · `resource-leak` ·
`uninit` · `use-after-free` · `double-free` · `format-string` · `integer-overflow` ·
`race-condition` · `hardcoded-secret` · `deadlock` · `crypto-misuse` · `injection` ·
`divide-by-zero` · `unchecked-return` · `path-traversal` · `sizeof-misuse` ·
`signed-compare` · `signal-handler` · `dangerous-function` · `argument-type` ·
`data-representation`

每种类型有对应的 AI Agent skill（`extension/shared/skills/<type>/SKILL.md`），提供
分类规则与误报识别指南。

## 9. 行内豁免（In-source suppression）

在目标行的上一行写 `// secguard-disable-next-line: <type>` 即可永久豁免该行；支持 `all` 通配与 `reason=` 注释，也支持同行 `// secguard-disable-line:` 与块注释形式：

```c
// secguard-disable-next-line: null-deref reason=外部契约保证非空
*p = value;

code(); // secguard-disable-line: buffer-overflow
```
