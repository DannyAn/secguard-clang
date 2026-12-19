# Changelog

本项目遵循 [语义化版本](https://semver.org/lang/zh-CN/)。所有显著变更记录于此。

## [未发布]

## [0.13.0] - 2026-12-19

本版本起开源版本独立演进：累积约一个月的缺陷检测能力、报告精度与工程质量改进，支持漏洞类型由 29 → 32。

### 新增 3 个漏洞类型（29 → 32）

- **`loop-bound`（CWE-606/834）**：循环上界与迭代分析——提取 `for`/`while`/`do` 的归纳变量及其条件上界，仅报告两种高信号形态：`unchecked_input_bound`（上界为参数或 `recv`/`read`/`fread`/`getenv` 等外部输入且无上限守卫）与 `bound_mul`（上界为 `var * var` 的溢出易感迭代计数）；常量界、递减、遍历与 `while(1)` 常驻循环不报告，全部 `suspected`（#338）。
- **`loop-termination`（CWE-835）**：循环终止性与推进分析——三种保守形态：`no_progress`（退出条件变量在循环体/更新中从未被赋值）、`zero_step`（每次写入可证为空操作，如 `i += 0`）、`continue_bypass`（`continue` 先于所有推进写入）；只追踪函数局部、`while(1)`/`for(;;)` 跳过、`break`/`return`/`goto` 抑制，全部 `suspected`（#340 / #341）。
- **`blocking-while-locked`（CWE-662）**：持锁期间的阻塞调用检测——复用 race/deadlock 锁表加每互斥锁的 must-hold CFG 分析，仅在至少一把锁在所有路径上确定持有时报告；建模 `trylock` 成败分支、排除 `cond_wait`，显式非阻塞形态（`MSG_DONTWAIT`、零超时）跳过，全部 `suspected`（#343）。
- **`switch-fallthrough` 扩展 CWE-478**：从「仅枚举覆盖缺口」扩展为「未处理值造成实际状态缺陷」——识别缺少有效 default 时遗漏值是否导致状态变量保持旧值、循环无法推进、解析/结果变量未更新（`unhandled@loop_progress`/`unhandled_state`）；有效 default 抑制、sentinel 枚举不计入覆盖要求，全部 `suspected`（#339）。

### 报告：独立复核兜底 + 定位/上下文精度

- 新增独立 LLM 复核阶段（AI 研判兜底）：`report --list-validation` / `--validate-json` 与 `report --audit --output-mode strict|balanced|legacy`，对每条 confirmed finding（机器 auto-confirmed 与 AI 研判确认）重读真实源码做终审，`strict`/`balanced` 仅导出复核确认的发现，`validation_status`/`validation_reasoning` 列随库迁移（#347 / #348 / #349）。
- 分层候选 Code Context：可配置 ±20 行 L1 + 全函数 L2，候选文件按需嵌入局部上下文（#331）；新增 context-assembly 遥测（#332）。
- `result.sarif` 每条 finding 的 `region` 输出 `startColumn`/`endColumn`（SARIF 2.1.0 标准字段，1-based 字符计数，多字节 UTF-8 不被切开；超长行按 400 rune 边界截断，源码不可读时降级为仅行号），`contextRegion` 保持不变（#355）。
- 子 CWE 在 `result.sarif` 中显示可读 kebab 名（#350）。
- 同一元素上的 OOB 写（CWE-787）与读（CWE-125）去重为一条 finding（#353）。
- `metrics` 增加端到端计时并按用户价值排序字段（#342）。

### 误报削减

- issue #289 误报消除卡 T1/T4/T5/T6（#290）：T1 从被调函数体内证据推断所有权转移（按名字匹配不到的分派调用不再误报泄漏）；T4 `crypto-misuse` 接受算法清单 `[crypto_misuse.accepted_algorithms]`；T5 `format-string` `internal_runtime` 普查分类；T6 锁返回值空守卫回归。
- 结构体字段的分配/释放按 `base+field` 键配对（issue #288），消除字段级内存泄漏误报（#291）。
- 泄漏裁决诚实化 + `transfer-unknown` 浮出：无法确定所有权转移时显式标注而非静默判定（issue #328）（#329）。
- 释放助手摘要释放任意参数而非仅首参（#304）；启发式释放器首参默认按 release-model 处理（#307）。
- 配置：建议发现与用户配置合并而非遮蔽（#305）；解析缓存上限改从解析器 AST 缓存推导（issue #301）（#306）。
- 跨文件 `GlobalArray` 名字遮蔽（局部堆指针不再捡起他文件 file-scope 数组容量）+ 启发式多参包装分配器首参伪容量（fail-closed）双修复（issue #345）（#351）。

### 部署 / 扩展

- 插件直接运行内置 `secguard` 二进制而非探测 PATH（#297）。
- 加固 Step 5.5 review-JSON 写入 + F3a 通知纪律与 F13 无试探性 claim（issue #296）（#298）。
- 停止把 `secguard` 部署到 `~/.local/bin`，改为构建进仓库 `bin/`（issue #294）（#299）。

### 工程质量（phase-2 工程整改）

- 生产代码 errcheck 清零、`golangci-lint` 未设上限告警清零、遍历错误透传；解析文件遍历在 evidence/graph 间共享；chunked `List*ByIDs` 查询与 `queryList` 模板统一；dataflow/range/scope plumbing 去重。
- `runReportCmd` 按模式拆分、uninit 检测器超大函数拆为 collect/compute/emit、声明式 filter-chain 迁移完成。
- 测试加固：golden 基线、perf 基准、CWE parity 测试、宏/符号/repofacts/evidence 覆盖率提升。

验证：`go build -buildvcs=false ./...`、`go test -buildvcs=false ./...`、`go test -buildvcs=false -tags nosqlite ./internal/log/ ./internal/planner/ ./internal/db/` 全通过。

## [0.12.9] - 2026-11-16

### Issue #278 / #279 / #280 — SARIF fix_strategy 文本与 scan_id 校验

- `result.sarif` 的 `fix_strategy` 剥离 Markdown 强调符号，避免格式化噪声写进交付物；`report --audit` 对未知 `scan_id` 显式拒绝而非静默产出空报告。

### Issue #281 / #282 / #283 — 生产误报削减 + 扫描韧性

- 泄漏检测识别业务命名的释放助手（`*_free`/`*_release`/`*_destroy` 等）为 leak-free，消除 M1 残留误报；窄化 FP 削减（M2/M3/M6）。
- 新增 `needs_more_evidence` 终审裁决：复核无法判定时保留首轮机器裁决并导出 SARIF 标记，不再「判不了就当驳回」。
- race-condition 互斥锁配对改为按 CFG hold 而非行号区间（#282 F8），消除跨行配对误报。
- 新增 `secguard finalize <scan_id>`：主机故障/中断后回放已暂存裁决、结算类型、重新生成 result.sarif/findings/report.md；并暴露为 OpenCode/OpenCode-NGA 的 `secguard_finalize` MCP 工具（`needs_more_evidence` 终审裁决同步进 `secguard_review` 工具文档）。

### 扫描会话 round-1 检视修复

- `status --per-type`：`uncovered_ranges` 在裁决台账完整（`remaining == 0`）时读空，修复「台账已清零却报整段未覆盖」的自相矛盾（OpenCode 子代理不落 settlement 文件时的重派误判）。
- AI 阶段计时：`complete-type` 结算时记录 `finished_at`，`measureAIStageTiming` 在无 queue/work 拆分时用 claim→complete 跨度，修复自测耗时系统性低估；`ai_stage.batches` 更名 `settled_ranges`（澄清其为结算 range 数而非子代理派发数）。
- auto-confirm 推理文本：`int_min_div`（`INT_MIN / -1` 有符号溢出）不再误写为 "division by zero"；容量未知不再渲染为 "capacity: 0 elements"。
- `report --list-auto-confirmed` 每行新增 `vuln_type`，消除 Step 5.5 复核对多 CWE 类型的手工 CWE→类型反推。
- hardcoded-secret 新增「patterned body（重复/连续序列）即便前缀像真密钥也驳回」精度边界；integer-overflow SKILL 补 `call_sites` 证据片段（修复一致性测试）。
- Output Format 新增 `confirmed_total > 40` 时问题表按 Skill 收敛的规则。

## [0.12.8] - 2026-11-14

### Issue #269 / #271 — 确认误报削减（buffer-overflow / switch-fallthrough）

- buffer-overflow 的容量守卫若以 `goto` 退出（`if (cnt >= SUB_MAX) goto ERR;`），此前 `bodyExits` / `stmtAlwaysExits` 只识别 return/break/continue，导致已守卫的写入被误报为无界 CWE-787；现将 `goto` 加入两处退出识别器，并新增字段下标 / 局部拷贝 / 数组 OOB 三类 goto 守卫回归 fixture（含必须仍出种子的无守卫正对照）。
- switch-fallthrough：落入「下一个 case 仅以终止语句开头（`default: return;`）」的穿透在行为上等价于 break（不共享下一个 case 的任何语句），检测器不再误报；下一个 case 在返回前仍有语句的穿透保持上报。新增 sf15（落入 return，抑制）与 sf16（落入有语句的 case，仍报）。

### Issue #270 / #257 / #272 — 结构化、证据驱动的修复策略

- `fix_strategy` 由「可直接粘贴的代码」改为结构化契约（Recommended Fix / Required Conditions / Implementation Guidance / Constraints and Pitfalls / Validation），从该 finding 自身的 Summary/Reasoning/Exception Check/Code Context/Evidence 推导并按 finding 缩放，对无法核实的事实显式声明，不再虚构调用方或容量；`secguard_report` MCP 工具描述与 `SKILL_TEMPLATE` 同步。
- 25 个类型 skill 的 Fix Suggestions 迁移到该契约；divide-by-zero / signed-compare / sizeof-misuse / unchecked-return 补齐此前缺失的 Fix Suggestions；path-traversal 移除多余代码围栏。
- 修正 AI 阶段计时单位：`created_at` 已是 unix 毫秒，去掉 `*1000` 造成的假微秒（`ai_duration_ms` 不再出现 16 位量级）；补 `fix_strategy` 换行转义指引（换行是真实换行或 `\n`，绝不为字面 `\\n`），并加回归测试。

### E2E 扫描 round-1 检视修复

- report：仅 auto-confirmed 的类型（deadlock / invalid-free / signal-handler / use-after-free）保留在 per-skill 审计表中，不再折叠为「全部过滤」，避免隐藏机器确认发现并误标为过滤丢弃。
- evidence：unchecked-return 的 `discard` 事实加 `contract@unknown` 门控，透传分配器结果的 `(void)` 丢弃不再被驳回（基准 UC-03 正对照要求确认）。
- skills：补 write/send 分类规则，使 skill 列出的证据形态有对应裁决（短写属数据完整性，非内存安全缺陷）。
- docs：支持类型数 28 → 29（补 unbounded-length-copy）。

### Issue #273 — 深挖报告 CRITICAL/HIGH 修复（#274）

对每一条从 issue #273 回源验证后修复真实本地缺陷，误诊与架构级条目在 PR 描述记录而非过度工程：

- db：`WithTx` 在 panic 时回滚（泄漏的延迟事务会持有连接，写入后更持有 SQLite 写锁，几次 panic 即耗尽 `SetMaxOpenConns(4)` 拖垮管线）；`ReplaceFuncPtrWrites` 的删+插改为单一立即事务（撕裂表会打断下一阶段解析的间接 CALL 边）。
- planner：`ContractGapFilter` 先判 `fn == nil` 再解引用 `fn.FileID`。
- graph：别名构建器按名称映射到所有同名函数（每翻译单元的 `static` 同名是合法 C），不再只保留最后一个；悬空返回检测改用 ownership 层的 `releaseFunctions` 表而非硬编码 `free`；复合赋值（`x += f()`、`q += p`）不再被当作直接赋值建立 RETURN 边 / 别名。
- evidence：bounds-check 退出检测 AST 化（`stmtAlwaysExits`），不再因字符串字面量里的 "return"/"break" 误判退出；null_source 注释与裸 `0`（空指针常量）行为对齐。

### Issue #275 — 深挖报告 P0/P1/P2 修复（#275 / #276）

对每条从 issue #275 回源验证后修复；设计级提示注入得到数据边界 prompt 规则，更大的边界 token / 权限加固记录为后续：

- **P0-1** db 只读绕过：`OpenReadOnly` 改用 SQLite URI `mode=ro`（引擎级只读）+ URI 转义路径，多语句 `PRAGMA query_only=0; DELETE ...` 不再能重开写；`OpenWithOptions` 同样转义 `?`/`#`/`%`。
- **P0-2** OpenCode 工具会执行工作区 `.opencode/bin/secguard`：`findSecguard` 收敛为单一共享模块，只解析插件内置二进制或 PATH `secguard`，绝不解析工作区相对路径；consistency checker 与 build-packages.sh 携带共享模块，deploy.sh 与 `release/install.sh.tmpl` 同步复制 `findSecguard.ts` 并校验（#276）。
- **P1-1** suppression/baseline 键补 `variable`（同一行被驳回的 finding 不再吞掉同行另一变量）；旧空 variable 行按通配集保持整位置行为。
- **P1-2** `--skip-detectors` 复用陈旧事件：`detectorsComplete` 要求记录已完成检测器集合 == 必需集合，跳过检测器后会重跑检测器而非复用其事件。
- **P1-3** 索引器跟随符号链接/特殊文件越界：`WalkCFiles`（及 repofacts/symbols 头文件普查）跳过一切非常规文件。
- **P1-4** findings/ 投影按「路径末两段」折叠同尾路径：finding 身份与 latestPerLocation 键改用完整归一化路径。
- **P1-5** Windows 绝对路径生成非法文件名：`sanitizeFilename` 改为字符白名单，`shortFile` 归一化 `\`，不再泄漏 `\`/`:`/控制字符。
- **P1-6** report 接受未索引绝对路径：`resolveFindingFilePath` 对索引外绝对路径返回空，两条写路径拒绝，`--audit` 不再嵌入任意本地文件。
- **P1-7** `classify --dry-run` 会写库 / executor 误标 done：dry-run 跳过 auto-confirm/scan-stat/done/finding 持久化；dismissed 落入 candidate_verdicts；批次错误/缺失/inconclusive/escalation 保持类型 pending 并记录 incomplete task。
- **P1-8** 未信任源码拼入 prompt：worker prompt 与 agent-body.md 增加不可覆盖的数据边界规则。
- **P1-9** `index` 在 detector/事件批量落盘失败时仍返回 ok：事件 flush 失败浮出为 detector error，命令非零退出并标记 partial。
- **P2-1** `secguard_report` stats/read 把 `--scan-id <id>` 当一个 argv：改为 argv 数组。
- **P2-2** `removeFlag` 吞掉布尔 flag 后的参数：新增 `removeBoolFlag` 处理 `--dry-run`/`--all`/`--list`。

验证：`go build -buildvcs=false ./...`、`go test -buildvcs=false ./...`（24 包）、`go test -buildvcs=false -tags nosqlite ./internal/log/ ./internal/planner/ ./internal/db/`、`release/check-extension-consistency.py` 全通过；样例项目 E2E 扫描（OpenCode 安装）全 29 类型研判完毕、未分类候选 0、无缺失类型。

## [0.12.7] - 2026-11-12

### Issue #255 — 全局容器浅释放导致的字段内存泄漏检测

- 新增跨函数分析链 `global container → element object → 对象持有的堆字段`：repofacts 增加独立于 layout 的指针成员普查（PointerFields），未知布局结构体也能得到声明的指针成员；memory_leak 收集全局容器声明、字段堆存储、create/init wrapper 的参数→字段存储，以及各函数的容器槽位 load/release/clear 与已证明的字段释放。
- 泄漏字段在删除函数的 **槽位清空行**报告，附完整引用链、浅释放见证与分配/存储见证；候选保持 suspected（不自动确认，因为扫描外的析构函数不可见）。
- 存储进 wrapper 对象、wrapper 再入容器槽位的分配由 `container_transfer` 释放重归属，create 点不再被报为确定泄漏（修正后的代码不产生候选）。
- planner/report 新增 `container-field@` / `shallow-free@` / `field-alloc@` hint token、删除路径证据叙述与修复建议；memory-leak SKILL.md 记录该形态。
- fixture tc183–tc191 覆盖指针的指针、指针数组、单指针、返回 wrapper、参数填充 wrapper、直接槽位释放、深链 helper、借用字段、槽位不清空等正例，以及返回非容器 wrapper 保留 create 点报告的召回护栏。

### Issue #261 — 检测/CLI 反馈整改（5 项落地）

- `report --write-json` 返回 `dismissed_persisted`（`dismissed_written` 的别名），并澄清 dismissed 判定**会**写入 `candidate_verdicts` 而非被丢弃；文档中 candidate_verdicts 去重键由 function 更正为 variable。
- `status --per-type` 暴露 `seed_count` 与 `pre_ai_collapsed`（raw→final 缩减量），使正数 remaining 不再被误读为未分类工作量；该指标为过滤链 + 同位置去重的总量，非纯去重计数。
- format-string 在 taint-source 之后运行跨函数常量路径证明，转发格式参数的 logging wrapper 在所有调用点均为字面量时被丢弃。
- buffer-overflow：经 `&` 传给 dest-writer 参数的下标（如 `memset(&arr[i], ...)`）归类为写，路由到 CWE-787 而非 CWE-125；并新增负数用例钉住只读算术表达式（`arr[i] + arr[j]`）仍为读。
- memcpy_s/memmove_s 等 `sizeof(cap,count)` 相等即视为不可失败的抑制被**回退**：相等只是必要条件，src/dst 可能为 NULL 或重叠，据此判定失败分支不可达会隐藏真实泄漏；安全修复需要完整的非空 + 非重叠前置条件证明，超出本次范围。
- issue 中需要更大跨函数/taint/区间工程的条目（1/2/6/7/9）留待后续，item 4 已在 certain-uninit tier 降级。

### Issue #257 / #258 — 报告输出修正

- **上下文感知修复策略**：unchecked-return 不再一律建议 `< 0`（strdup 失败返回 NULL），dangerous-function 不再一律建议 `strncpy_s`（atol/atoi 需换 strtol 家族）；按 callee 名称与禁用调用策略类别渲染针对性修复，空 callee 名有护栏。
- **SARIF result 结构重组**：`message.text` 改为单行缺陷描述（AI 摘要，或最小 `<type> in <function>` 回退），去掉 `message.markdown` 重复；`confidence` 改为 0.0–1.0 数值；修复策略从 SARIF `fixes`（会被理解为承诺具体补丁）移入 `properties.fix_strategy` 并移除 `fixes` 字段；函数名移至 `properties.function`；指纹改用 DB 的内容寻址指纹（`fingerprints["secguard/v1"]`）与 sink 行真实 SHA-256（`partialFingerprints.primaryLocationLineHash`），替换此前函数:行拼接的伪哈希。finding 模型、检测逻辑与 SARIF 文档顶层结构不变。

验证：`go build ./...`、`go test ./...`（21 包）、`go test -tags nosqlite`（log/planner/db）、`release/check-extension-consistency.py` 全通过。

### 重发（2026-11-13）— 现网反馈修复

v0.12.7 首次发布（2026-11-12，commit `046b41a`）的构建在现网测试中暴露缺陷。本次以同一版本号重发：tag 指向包含下述修复的提交，二进制、插件包与 `SHA256SUMS` 全部由新 tag 提交重新构建。

- **auto-confirm 误报盲区（issue #263，PR #265）**：uninit 补齐内联汇编输出约束、dest-writer I/O 参数写入契约与 `void *buf[N]` 指针数组识别；stack-address-escape 跨文件收集 typedef 换名视图，opaque typedef 降级为 suspected；`abort`/`exit` 等 process_exit 告警标记为策略类并与安全漏洞 severity 隔离，`*_free`/`*_destroy`/`*_assert*` 等 fail-stop 函数分支内的 abort 默认抑制；新增 `auto_confirm_overturn_rate` 健康指标。
- **大仓库扫描可靠性（issue #264，PR #266）**：`_index_shards.json` 提供范围→分片权威映射，`status --per-type` 返回 `index_shards`，跨分片范围解析到每个覆盖分片；README/QUICKSTART 记录 `scan` 退出码约定与三条 pipeline 安全信号；`boundedByParam` 增加 10k 深度与嵌套三元回归护栏。

### 二次重发（2026-11-13 晚）— 安装路径与检测器栈溢出

同一版本号再次重发：tag 重新指向包含下述修复的提交，二进制、插件包与 `SHA256SUMS` 由该提交重新构建。

- **安装路径冲突（issue #267，PR #268）**：`install.sh` 不再默认安装到 `/usr/local/bin` —— 系统路径里的旧版 secguard 会遮蔽插件内置二进制并被 PATH 优先解析（现网即由遗留的 v0.12.3 触发栈溢出）。默认安装目录改为 `~/.local/bin`；`sg_resolve_bin_dir` 去掉 `/usr/local/bin` 偏好并要求候选目录可写；安装结束时对遗留的系统路径 secguard 打印显式告警与删除命令；`uninstall.sh` 同步默认值。
- **integer_overflow 递归栈溢出（issue #267，PR #268）**：`nodeInfluenced` 改用显式栈遍历，长宏展开表达式链不再耗尽 goroutine 栈；新增 200k 深二元链与 200k 深嵌套括号的回归测试。

## [0.12.6] - 2026-11-10

### Issue #253 — 超大仓库扫描性能、候选精度与失败可见性（P0/P1/P2 主体 + 检视修正）

针对 3435 文件 / 812064 行生产仓库（端到端 4h56m，其中扫描器 502s、AI 编排 17259s、4523 候选仅 286 确认、93 条 auto-confirm 全部误报）的整改，覆盖 P0-1/3/4/5/6、P1-1、P2-1、P2-6/P3-3，并对实现做了两轮代码检视修正。

- **崩溃与失败可见性（P0-1/P0-3/P0-4/P0-5）**：`boundedByParam` 增加 visited + 深度上限，赋值环/数千层深链不再把 goroutine 栈打爆；`--skip-detectors` kebab→snake 归一化，未知名称硬失败并列出合法列表；失败扫描回填 `duration_ms`，panic/普通失败即时写 `.failed`，runtime fatal 经 `debug.SetCrashOutput` 镜像进 `scan.log`，stale sweep 区分 crash/interrupted；`graph_build_complete` 与 `reuse_fingerprint` 在 detector 之前落库，skip 集合不再进图指纹，detector 崩溃后重试只重跑 detector、复用 graph。
- **候选精度（P0-6/P2-1）**：新增 `[scan].precision_tier`（`balanced` 默认 / `strict` / `off`），complete-program 扫描按 non-proving 层策略预驳回（ledger `precision_fail_open`，literal-NULL 见证永远保留）；union 共享存储不再报 partial-init，并把 typedef union 收集扩展到 header（tree-wide）；`SLL_Scan` 等不透明遍历宏的长循环 sink 降为 suspected；区间引擎按 guard 边细化、剪除不可达分支；callee 对除数为零做 clamp 时不再自动确认；open-world taint 假设不再单独提升 confirmed；UAF/uninit 事件携带列号，`mustReachingAt` 只看 sink 前状态，修掉同线条件 free/init 被自动确认的误报；buffer-overflow 的 OOB 证明新增支配性边界 guard（`if (idx >= K) continue/return`、`if (idx < K) { access }`），不再穿过已消除的越界路径。
- **状态与遥测（P1-1/P2-6/P3-3）**：settlement `created_at`/`heartbeat_at`/`finished_at` 统一 unix-ms，`wall_ms` 优先 queue+work，吸收报告不覆盖 claim 的派发时间；`status` 的 confirmed/auto/reviewed-out 按 scan 限定并镜像 `Finding.FinalStatus()`，与 `report --audit` 对账；`report.md` 的 Functions scanned 在热缓存重扫时不再为 0。
- **批处理容量**：维持 `N = floor(12 / r_type)` 的 per-subagent evidence-open 预算，不引入会突破 12-open 上限的固定开销项；固定开销摊销需配合“单子代理多 range”的编排改动。
- **基准门禁**：`examples/c-vuln-benchmark/benchmark-secguard.toml` 显式关闭上述生产精度预驳回，使 recall 门禁继续衡量 detector/planner 检出能力；CI 与 benchmark.md 同步，实测 recall 132/132、FP 0、FN 0。

验证：`go build ./...`、`go test ./...`（21 包）、`go test -tags nosqlite`（log/planner/db）、`release/check-extension-consistency.py` 全通过；PR #254 的 pr-benchmark `pass`。

## [0.12.5] - 2026-11-07

### Issue #250 — extensions+sgre 联动超大仓库扫描系统性修复（68 项检视）

针对超大 C 仓库（1750+ 文件）扫描的结算状态机、写回契约、容量模型、续扫复用、MCP 契约、性能与内存的系统性断裂，共 10 个修复 commit，全部通过全量测试、生产冒烟（redis/src，218 文件/5823 函数）与两轮端到端样例项目验证（ground truth 263/263、recall 132/132）。

- **完成判定与写回契约（结果正确性底线）**：类型完成改为 range 覆盖派生（不再单批结算即全类型 done）；`--complete-type` 先做覆盖校验，不再伪结算在途 claim；audit dismissed 改读 `candidate_verdicts` 台账（不再用 `Candidates−AIConfirmed` 残差冒充），`unclassified` 按类型真实计算并告警；audit 终态门禁（未完成类型默认拒绝，`--allow-partial` 输出 PARTIAL 标记产物）；截断 `--write-json` 显式 partial 并非零退出；dismissed 与 confirmed 同一事务写回，单条 `--write` dismissed 也写台账；settlement 落盘协议统一为裸 JSON（解析端兼容旧 fence），零 confirmed 批次也必须写 dismissed-only。
- **身份与状态机**：claim 新增 `heartbeat_at` 心跳租约（新鲜 chunk/report 续租，慢活 worker 不再被 TTL 误接管），`status --release-claim/--fail-claim`（holder CAS）；range 解析为真实候选区间，claim 拒绝区间重叠与未知 scan_id/type（不再产生孤儿行）；`candidate_verdicts` 身份键统一为 `(scan_id,vuln_type,rule_id,file_path,line_number,variable)`（与 findings 一致）；rule_id 落库规范化，空 function 重试不再抹掉已有函数名；`candidate_count`/`remaining` 不再二次扣除 auto-confirmed；候选证据与 `_index.md` 显式输出每候选 Rule ID/Vuln Type（多 CWE 子类归属正确）。
- **续扫正确性**：`graph_build_complete` 在重建开始即失效（不再复用半成品 graph+旧 events）；新增 `detectors_done` 完成位图，detector 失败/事件批丢失后强制重跑（不再永久假阴性）；reuse 指纹覆盖工具版本、detector 注册表、skip-detectors、exclude、compile_commands；文件级 index/parse 失败进 `scan_incomplete_tasks` 并置 incomplete；graph 边写失败使 builder Build 返回错误；planner 的 `loadFuncFiles`/`listFilesByID` 返回 error 并沿 filterErr 上抛（19 个调用点）。
- **编排与 MCP 契约**：`suggested_batch_size` 上限 100、实测 r=0 不再回退 0.30；r_type 样本 SQL 先过滤 done；status 补全与 scan 同一 active-type 集合；MCP 增加 audit/complete_type/stats actions、vuln_type 透传、db_path、分页、错误分类（busy≠无索引）、withKill 超时杀进程（不再 outcome 分裂）、partial 写结果保留、scan 全 envelope 与 type filter；同步宿主唯一调度循环（超 host_max 队列不再提前 finalize）；强制证据类型容量下界、12 次预算为 batch 级、heavy 类型独占批次、group verdict 必含 chain-root、filtered 复用 range 调度、DSH 完成条件与生命周期对齐、临时文件名带 holder 维度；一致性脚本新增 MCP 契约断言与 withTimeout 禁词。
- **性能与加固**：`ParseCached` singleflight 锁外 parse（冷缓存并发不再名存实亡）；`returnSummaryResolver` 流式常量提取（不再全仓 AST pin），fileParseCache/sourceLineCache LRU 上限；settlement 吸收 mtime 增量游标（未变轮询零写锁）；status/stats 计数 SQL 化（不再全表物化 findings）；16MiB 单文件上限；WithImmediateTx panic defer 回滚；indexer Close；runner 输出 4MiB 截断；review-json IMMEDIATE+预取；autoConfirm 单事务批量；事件批回滚返回 0。
- **生产兼容性（根因修正）**：移除 `security_events.event_type` 与 `settlement_stats.status` 的 CHECK 枚举（词汇表由 detector registry 拥有，存储层只做存储），**无 migration、无 schema 版本适配、无新增外键**；一致性守卫反转为"CHECK 不得回归"。
- **F13 claim ↔ complete-type 纠结彻底解决方案**：完成判定统一为 **`unclassified == 0`**（`candidate_count − AI confirmed − dismissed == 0`，与 audit 门禁同一身份），complete-type 通过时自动结算该类型 claim，**不再需要 settlement 文件或 release-claim**，orchestrator 不再纠结；附带修复跨连接查询死锁（verdict 计数改同一事务连接）。
- **path-traversal 精度边界**：编排文档补充"unproven parameter with no tainted caller and no census → dismissed"（与 SKILL.md 一致），消除 Claude 轮次发现的 P6-05 误报。

验证：全量 `go test ./...`（21 包）与 nosqlite 子集全绿；生产冒烟 `completion=complete`、`detector_errors={}`、候选 4789、复用 graph+detectors 全 phase skipped（约 54 秒 vs 首次 3.5 分钟）、内存峰值约 846MB 有界；OpenCode 轮次 ground truth 263/263、FP 0、FN 0；Claude Code 轮次 recall 132/132、FN 0、FP 1（已定位并修复指令边界），orchestrator 不再纠结 F13/complete-type。

## [0.12.4] - 2026-11-07

### Issue #241 — memory-leak 误报消除（地址解包 + 结构体字段清理识别）

- **取址别名清理识别**：`memory_leak.go` 的 `argIdentifier` 解包 `&`（取址）运算符——`q = &p; free(q)` 这类经别名指针执行的清理不再被漏认成泄漏；配套回归测试 `TestMemoryLeak_StructFieldCleanupByAddress` 与 fixture `tc_ml_struct_field_cleanup.c`。
- **字段级清理守卫识别**：`isNullCheckCondition` 匹配结构体字段前缀（`p->field == NULL`），字段级清空被认作有效守卫。
- **allocdiscover 建议增强**：`secguard index` 的建议配置新增 `ownership_transfer_calls` 与 `iterator_macros` 两节推断，让大仓里非标准 free 函数与迭代器宏导致的 memory-leak 误报在采纳建议后即被抑制。

### Issue #242 — 增量扫描 canReuse 三处漏洞（陈旧图复用致漏报）

- **文件删除（CRITICAL）**：`indexer.WalkCFiles` 只遍历现存文件，已删除文件在 DB 中残留 functions/graph_edges/security_events，`FilesChanged=0 → canReuse=true`，plan 沿用陈旧边。新增 `detectDeletedFiles()` 将 DB 与文件系统做 diff，经 FK `ON DELETE` 级联清除；覆盖"文件被目录替换"（`IsDir` 检查）。
- **配置漂移（CRITICAL）**：编辑 `secguard.toml` 不再复用缓存图——新增 `ConfigChecksum()`（解析后配置 TOML 的 SHA256，解析失败记 `default`）存入 `pipeline_meta`，`canReuse` 校验配置指纹不变。
- **未完成图（HIGH）**：崩溃扫描可能留下 `graphExists=true` 的残缺图——新增 `graph_build_complete` meta 标志，仅在图+检测器全部完成后置位，`canReuse` 要求该标志。

### Issue #243 — 并发调度指令冲突消除（AI Agent 反复纠结根因）

- **`--complete-type` RED LINE 冲突（CRITICAL）**：agent-body.md 内部直接矛盾（一处"绝不调用"、一处"要求调用"），command-instructions.md 同样自相矛盾，agent 在两态间震荡空耗轮次。统一为：子代理**绝不**调用 `--complete-type`，编排器在吸收报告时标记类型完成，Structured Report Protocol 的 `processed_types` 是完成信号。
- **"等一轮"与 F8 同轮冲突（MEDIUM）**：F11 超时恢复的"等一轮再查"与 F8"结束轮次前必须产出最终报告"冲突致 agent 停摆。改为"同轮继续处理其他批次，然后再查 `--reports`"。
- **全占位空等冲突（MEDIUM）**：全部批次 `claimed:false` 时指令只说"不再派发"未说下一步，与 F8"无中间状态"冲突致挂起。改为"不得结束轮次——同轮持续吸收已完成批次（`status --reports` → `--per-type`）并重试认领"。
- **文档配套（#247）**：批次预算收紧（`batch_candidate_count` 以批次最重类型的 `r_type` 计算单批上限）、宿主感知 liveness（同步/异步宿主的小类型策略分流）、F11b 中断恢复补充。

### Claude Code marketplace 注册 + 并发结算生命周期 + 部署校验（#248 / #249）

- **官方 Claude Code marketplace 注册**：`sg_register_marketplace` 参数化清单目录（官方 `.claude-plugin` / CodeAgent `.cac-plugin`）。缺这步时 `claude plugin list` 报 "Marketplace local-secguard not found"、注册了但目录缺载荷时报 "Plugin directory not found"——两种断点下 commands 都不加载（skills 仍被直接扫到，表现为"技能在、命令不在"）。install 与 uninstall 对称处理。
- **结算认领生命周期修复**：happy path（`report --complete-type` + `report --audit`）从不调用 `status --reports`，类型级预派发认领占位（`status='dispatched'`）挂满整个 `claim_ttl`——类型持续读作 in-flight（re-plan 会跳过它）、新认领输给僵尸持有者。现 `--complete-type` 关闭该类型的 dispatched 认领行；`--audit` 在测量 AI 阶段前自行吸收 `.sgre/.tmp` 结算报告（幂等），ai_duration 自测量与认领关闭不再依赖编排器显式轮询；`status --per-type` 对 terminal-done 类型不再报 in-flight 区间。两个回归测试固定双侧行为。
- **deploy.sh 部署校验**：dev 部署不再可能静默带出陈旧二进制——构建失败硬失败（旧版仅告警）、dev 构建戳入版本串（`--version` 可验证新鲜度）、全部安装面硬链接到规范二进制并逐一 sha256 校验、PATH 解析校验、写部署 manifest、校验失配硬失败；部署前清除上一次安装（陈旧裸名 agent 定义会遮蔽插件 agent）。
- **扩展文档修正**：子代理必须调用 PATH 解析的裸 `secguard`（仓内旧构建会对编排器二进制建的 DB 报 schema 不匹配）；源内标注（`finding/no_finding` 注释、`expect=` 标签）不是裁决事实——基准夹具自带标注且经常过期或故意矛盾；`.sgre/.tmp` 不再在扫描开始时清空（#238 §3.3 保留崩溃扫描载荷），批次一律写 scan-unique 文件名；派发优先插件命名空间 agent 并在首批前 sanity-check（`maxTurns ≥ 60`、工具含 `Write`/`Skill`），防旧裸名 agent 文件静默封顶每批次。

### 验证

- `go build ./...`、`go test ./...` 全量、`go test -tags nosqlite`（log/planner/db）、`release/check-extension-consistency.py` 全部通过；deploy.sh/lib.sh/install.sh.tmpl `bash -n` 通过。

## [0.12.3] - 2026-11-06

### Issue #226 反馈看护场景与 global-null 收敛层

- **文件级 static NULL 指针（CWD-SUB-1031）**：`null_source` 新增第三遍扫描，对 `static T *g = NULL;`（含零初始化）且在本 TU 内从未被改写的文件级指针，为每个解引用它的函数发出 `NULL_VALUE`（`origin=global_null`），planner 以 `null@global-null` tier（suspected，永不 auto-confirm）交给 AI。写入/取址/传参/文件内宏体赋值一律 fail-open；函数内同名局部/参数遮蔽不算作对全局的解引用。实现为每文件一次解引用普查 + 一次写入普查（不再按 global×function 反复全树 FindAll，69KB/20 全局/100 函数从约 30s 降到 0.15s 量级）。
- **未初始化指针条件（CWD-SUB-1140）**：`uninit_variable` 的声明遍历识别 `pointer_declarator`，`struct Node *node; if (node != 0)` 重新可见；保持既有 `DefiniteInitFilter` 的 CFG-must 证明类，不新增 auto-confirm 类。
- **反馈回归夹具**：新增 `testdata/feedback_watch/` 四类场景（CWD-SUB-1029/1031/1038/1140）及 1031 遮蔽负例、1038 packed/bitfield/重赋值/数组/typedef/多维/柔性数组/嵌套/工厂负例；README 能力矩阵同步为 0.12.3 实测。
- **证据与文档**：global-null 候选保留声明行 `src@N`；`extension/shared/agent-body.md`、`command-instructions.md`、`null-deref/SKILL.md` 的 tier 描述与 boundary 预驳回说明对齐（global-null 不被 boundary 预驳回）。

### Issue #228 Phase 1 — CWD-SUB-1038 Type Layout 检测

- **`internal/typeinfo`**：LP64/ILP32/LLP64 ABI 表、struct/union/指针/数组布局算法与四档 provenance（纯函数 + 单测）；宽度表收敛到单一真源（`graph`/`evidence` 委托 typeinfo）。
- **`internal/repofacts` layout census**：按 TU 内 struct/union 声明构建布局事实，`Facts.LayoutOf` 查询；pipeline 单次构建并经 ctx 共享给 detector 与 planner。
- **`detectCastObjectOOB`**：常量 `malloc(n)` 强转到 struct 后，`offset+size > n` 的字段访问产出 `layout_oob_read`/`layout_oob_write`（buffer-overflow/out-of-bounds 的 suspected 子类，CWE-787/125）。候选补全 `struct_type/alloc_size/field_offset/field_size` 证据与 `struct@`/`alloc-size@`/`layout-field@` hint；`buffer-overflow`/`out-of-bounds` SKILL 增加类别规则。
- **检视修正（零误报优先）**：嵌套内联 struct 定义不再把内层字段并入外层；字段按源码顺序、多维数组按维度乘积计算；内联 packed/位域/匿名聚合/`#pragma pack`/未知长度数组成员 → unknown；柔性数组按 C11 贡献 0 字节且 detector 跳过全部数组成员；union sizeof 向上取整到对齐；alloc 大小在 cast 行解析并随重赋值失效；`conn_new(4)` 这类工厂不再被当作字节分配器；嵌套成员访问不再按中间对象整体判断。
- **Phase 1 边界（文档化）**：per-TU compile_commands/ABI 接线、`sizeof`/变量分配大小、guard-vs-layout 比较、嵌套成员访问仍是 Phase 2；当前一律 `assumed_default_abi` + suspected。

### Issue #232 大仓 plan 阶段 OOM 收口

- **内存有界的事件匹配**：`ArrayOOBPrecedenceFilter` 不再全量物化 `BUFFER_ACCESS` 事件，改为按 `(file_id,line)` 的 location-key 集合匹配（事件 location 行不唯一，必须按行比较）；DB 新增流式 `ListEventLocationKeysByType`。
- **cgroup 感知默认值**：从 `/proc/self/cgroup` 的进程 cgroup 路径及其祖先解析最小有限内存上限（v2 优先、v1 回退，含 v1 unlimited sentinel）；未显式配置时 `go_mem_limit_mb` 取 85%、回压 high 水位取 70%，但**不放大**已有更小的显式 `GOMEMLIMIT`/配置。`secguard plan` 与 `scan` 共用同一套内存设置。
- **`scan <path> [type-filter]` 真正生效**：位置参数按逗号/空格解析为 plan 允许名单；未知类型、或全部被 `[disabled_types]` 关闭时在 index 之前直接报错（不再静默产出 0 候选的 "complete" 扫描）；扫描 JSON 回显 `type_filter`/`applied_types`。文档明确 index/graph/detector 仍全量，要省检测器内存用 `skip_detectors`。
- **stale scan 可见性**：启动扫描时把遗留 `running` 行对应的扫描目录写入 `.failed` 标记后再翻转 DB 状态；`--output-dir` 的 canonical 限制已文档化。

### Issue #230 自定义分配/释放函数自动发现

- **`internal/allocdiscover`**：`secguard index` 建库收尾阶段从已索引函数/声明、CALL 边和项目头文件宏中识别分配/释放候选，生成 `<cwd>/.codeagent/secguard-clang/secguard.toml.suggested`；配置加载新增该路径（去掉 `.suggested` 即生效）。不覆盖已有文件、从不修改 `secguard.toml`、失败为旁路；写入采用 O_EXCL + 失败清理，避免半截文件永久卡住重试。
- **识别质量**：命名（含 `_F` 变体）、签名、直接 CALL 证据（独立触发；非 void 返回不登记为释放器）、宏体展开（对象宏无体证据/谓词宏降级 needs review）三类线索；低置信度条目以注释形式给出，采纳时不会把未审视的猜测变成已声明释放器而自动确认误报。
- **采纳语义文档化**：项目级 `.codeagent/secguard.toml` 优先于建议文件且为整文件覆盖，已存在时应合并而非原地改名。

### 报告与研判可见性

- **report.md 显示扫描模式**：`scan_runs` 新增 `scan_mode` 列（`complete-program`/`boundary`，`ensureColumn` 平滑迁移），候选阶段与 audit 阶段报告的 Scan Overview 均输出 `Scan mode` 行——读者能直接看出完整程序扫描为何没有生成 `secguard.toml.suggested`；旧扫描无该值时不渲染该行（`TestScanOverview_ScanModeRendered`）。
- **Step 5.5 保留行也写复核结论**：原指令称「保留的行不需要写入」，导致会话中 43 条 auto-confirmed 全部保留时 `unreviewed_auto_confirmed` 告警无法清除、`result.sarif` 无法定稿；现要求保留行同样以 `review_status="confirmed"` 批量写入（同一 `--review-json` 批次），与驳回写入一并完成。
- **path-traversal 未证明参数统一驳回（FP P6-05）**：SKILL 规则自相矛盾——一处称无 census 的导出函数参数应 confirm，另一处（及 ground truth P6-05）要求无 proven taint 时 dismiss。现统一为：既无 `taint_source` 又无非常量 in-tree caller（`callsites@`）的参数一律 dismissed，导出 ABI 边界本身不构成证明。
- **文档整理**：三份 `SGRE_FULL_REPO_SCAN_*` 设计/评审文档移入 `docs/design/`；`examples/c-vuln-benchmark/` 下三份已由 `testdata/feedback_watch/` 夹具与本 CHANGELOG 结论取代的会话评审文档删除。

### 检视与协同

- 对 0.12.3 全部需求（#226/#228/#230/#232）做源码检视并修正 P1/P2 问题：plan 允许名单零类型静默、事件匹配按 location-id 的空抑制回归、global-null 的 N×F 全树扫描与同名遮蔽、嵌套/数组布局误算、alloc 流不敏感与宽泛 allocator 判定、建议配置低置信度误激活、agent-body/skill/hint 词汇漂移。
- 基准（`examples/c-vuln-benchmark`）复跑：recall 132/132、FP 0、FN 0；`go test ./...`、`go test -tags nosqlite` 与 `release/check-extension-consistency.py` 通过。

### Issue #238 — 调用链成环致 OOM/挂死 + 扫描生命周期加固（重发修复）

- **`callChain` 无限 append 致 OOM（P0）**：`filter_call_reach.go` 的 `callChain` 沿 `parent` map 反向遍历无 visited 集合、无深度上限；adopt 循环把 true entry 的哨兵父指针改写为另一节点，在互递归+取址的调用图上形成 2-环，`callChain` 无限 `append` 直至 `fatal error: out of memory`（8.5GB 单次分配）。修复：`callChain` 加 `visited` + `maxCallChainHops=64` 深度上限（防御性）；adopt 循环跳过 true entry（`entryIsTrue[node]`）从源头消除 2-环。
- **`chainRootName` 死循环挂死（P0 同类）**：`evidence/caller_null.go` 的 `chainRootName` 沿 `fwdBy` 参数转发 map 反向遍历，同形缺陷——互参数转发（`a(p)→b(p)→a(p)`）成 2-环，CPU 100% 永不返回（不 OOM 但进程挂死）。修复：加 `visited` + `maxParamFwdChainHops=64` 深度上限。
- **signal→cancel**：`main.go` 用 `signal.NotifyContext(SIGINT, SIGTERM)` 包裹 ctx，Ctrl-C/pod 终止取消扫描而非裸杀进程；`scanFinalState` defer 已用 `context.WithoutCancel` 记录 `failed`，scan_runs 行不再滞留为 ghost `running`。
- **panic recover 写 scan.log**：`runScanCmd` 加 recover defer，panic 时写 FATAL 行到 scan.log + stderr 并 set exitCode=1（此前 panic 无痕穿过 log closer，最后一行是 plan timing）。
- **.tmp 不再清空**：scan 启动不再 `RemoveAll(.sgre/.tmp)`，保留失败扫描的 agent settlement payload 供排查（此前每次重试静默销毁 AI 阶段中间态）。
- **plan-*.json 不累积**：`secguard plan <type>` 写稳定 `plan-<type>.json`（不带 epoch），重复调用覆盖而非累积孤儿文件。
- **scan --help 修正**：`type-filter` 说明从"减少 plan 阶段内存"改为准确描述——收窄降低并发 `Plan()` goroutine 数从而降峰值内存，而非缩小单类型候选量（issue §4 证明 24 候选仍可 OOM）。
- **GetLatestScanID 查错表**：`GetLatestScanID` 原查 `scan_stats`（plan 完成后才写），index 阶段失败的 scan 一行都没有 → `secguard metrics`/`status --per-type` 报 "no scan found"。改为查 `scan_runs`（pipeline 前就写），失败扫描对 metrics/status 可见。
- **测试**：新增 `filter_call_reach_cycle_test.go`（5 种环形态）、`zz_call_reach_cycle_e2e_test.go`（22 行 cycle.c 端到端回归）、`caller_null_chain_root_test.go`（2-环/线性/自转发）、`TestStore_GetLatestScanID_FailedScanVisible`（失败扫描可见性）。
- **验证**：P0 修复后 issue 仓库（1747 文件/51098 null-deref seeds）总内存 ~1-2GB，远低于 GOMEMLIMIT 27.2GB，不会 OOM。

## [0.12.2] - 2026-11-05

### auto-confirm 误报收敛与边界 fail-open 分层

- **初始化宏与移位位宽 auto-confirm 误报消除（Issue #214）**：`macros` 层识别 `INIT_*`/`DEFINE_*` 类初始化宏展开为常量赋值，uninit 候选不再对经初始化宏写入的变量 auto-confirm；integer-overflow 对移位左操作数做位宽提升判定（`x << n` 中 `x` 的窄类型提升后不溢出则不 auto-confirm）。新增 `[uninit] initialization_macros` 配置公开宏名单。新增 `tc182_shift_integer_promotion.c` 等回归用例。
- **边界 fail-open 按源层级收敛（Issue #215）**：`BoundaryFailOpenFilter` 不再用「有 in-tree caller 即保留」放行所有非证明 tier。`opaque-origin`/`external-unknown`/`callback-entry`/`assumed-return` 一律 dismiss（in-tree caller 不能证明外部入口非空）；`caller-arg` 仅在 call-site 为 hop 或有 literal NULL witness 时保留，`root` 链 dismiss。回调链统一降级，避免边界候选洪泛。
- **null-deref 边界 fail-open（#221）**：`NullableSourceFilter` 对边界 char 与裸参数根的 fail-open 语义对齐，回调链统一降级；新增 `zz_null_deref_boundary_char_test.go` 回归。

### implicit-contract 同块守卫与形状聚类（Issue #216）

- **同块守卫识别**：`ContractGapFilter.targetsGuardDominates` 新增 `branchGuardsTarget`，识别 `if (p != NULL) { p->field }`、`if (p == NULL) ...; else { p->field }`、`if (p != NULL && p->field)` 三类同块守卫（此前只建模 early-exit 形式）。`branchCoversLine` 用表达式文本消歧同行语句与条件操作数；`targetReassigned` 检测 guard 与 use 之间的再赋值（fail-open）。
- **形状聚类**：`shape_keys.go` 对 unchecked-index 候选按索引形状（常量/变量/算术/循环归纳）聚类，同形状只保留代表候选交 AI，避免同类重复研判。新增 `shape_cluster_test.go` 与 `tc_unchecked_index_cluster.c`。

### verdict 文件一致性与写可靠性

- **一个 confirmed finding 一个 verdict 文件（Issue #218）**：`SyncPerFinding` 用 `(function, variable, cwe)` 三元组作为 finding identity，同一 file:line 的不同变量/子类 CWE 各得独立 verdict 文件；`locateByBase` 改为 identity 匹配 + legacy fallback；`latestPerLocation` key 加入 cwe；`findingVulnType` 对 rule_id 不在 registry 的行回退到 vuln_type，避免从 review surface 静默丢失。`report/findings_test.go` 新增多变量/多 CWE 同行用例。
- **settlement/findings/dispatch 写可靠性（Issue #217, #222）**：`ClaimSettlementRange` 原子 upsert 预留 (scan,type,range)，stale/failed/reclaim 才接管，fresh dispatched/done 让位；`settlement_stats` 增 `finished_at` 列（COALESCE 保留旧值）；`crud_settlement_test.go` 新增 claim 竞态/接管/让位用例。findings 与 dispatch 批写失败显式返回错误而非静默吞。

### AI-stage 可观测性与自度量（#219）

- **self-measure**：settlement_stats 增 `evidence_opens`/`source_reads`/`repo_greps`/`needs_context`/`wall_ms`/`queue_ms`/`work_ms` 计数，worker 上报；`status --per-type` 暴露 live claims 的 `in_flight_ranges` 与计时。
- **queryable limits**：`status --limits`（F3a）查询配额余量；`--reports` 在无新报告时跳过 absorption 写锁（`perf` 4274d98）。
- **filter tables / worker heartbeat**：新增 filter 命中表与 worker 心跳，`ai_stage` 仅在实测时输出（`omit ai_stage when unmeasured`，94b91dc）。
- **report consistency（#223）**：verdict 文件与 DB/SARIF 对齐；`review_status` 文档同步。

### 测试

- 新增 `crud_settlement_test.go`、`schema_migration_test.go`、`contract_gap_test.go`（同块守卫）、`shape_cluster_test.go`、`integer_overflow_shift_promotion_test.go`、`unchecked_index_shape_cluster_test.go`、`zz_null_deref_boundary_char_test.go`、`zz_uninit_init_macro_test.go`、`findings_test.go`（多变量同行）、`markdown_test.go` 等；`go test ./...` 与 `go test -tags nosqlite` 全绿。

## [0.12.1] - 2026-11-04

### 全仓扫描内存/生命周期重构收口（P0/P1）

依据 `docs/design/SGRE_FULL_REPO_SCAN_ARCH_DESIGN.md`（v4）与 `架构重构检视DSFlash-Round1.md` 的 P0/P1 检视结果，修复 1700 文件级仓库暴露的 AST/CFG 生命周期、OOM 与 incomplete 语义问题。**默认配置下的 AST/CFG/事件预算、Go heap 预算、planner CFG 缓存均已在 1700 文件 / 5.1 万函数合成仓验证。**

- **AST 生命周期（P0-1/3/4）**：`ParseCached` 返回即持有借用，`forEachFile`/`forEachIndexedFile`/`graph.forEachFile` 在回调前后 Acquire/Release；缓存满且全被借用时返回 transient 借用，`Release` 归零即关闭树 + 专用 parser（不再保留只增不减的 transient 列表）；26 处 `fileParseCache` 构造全部接入 `Close`，`prime` 不再二次 Acquire；新增 `transientOrigins`/`liveFileParseCaches` 泄漏诊断。`max_cached_trees>0` 不再触发 AST 淘汰 SIGSEGV。
- **CFG 生命周期与 planner 缓存（P0-2/P1-2）**：新增 `CFGCache.Acquire` + `CFGLease` + `refs`，build 在锁外、per-key 单飞，LRU 只淘汰 `refs==0`；`flowResult` 用 `spans/startLines` 几何快照替代持有 cfg/AST，`heapStructFlow` 同样快照化；range/interval/int-overflow、null-deref、lifetime、double-free、taint、uninit、contract-gap、race 全部接回共享 CFG 缓存并即时释放。51K 函数合成仓扫描从 415s 降到 156s，候选数保持 34,000 不变。
- **`free_summary` 预算击穿（P0 内存峰值）**：旧实现第二遍 fixpoint 前为每个函数持有一个 CFG lease，实测 `cfg_cache_max_entries=500` 时日志仍为 `entries=10200`。改为 phase 1 只算直接事实、phase 2 逐文件重解析并在函数级释放 lease，不再持有全量 state。
- **incomplete 语义（P0-5）**：扫描启动 `BeginScanRun` 建 running 行；失败/超时用 `context.WithoutCancel` 写 `failed`；Detector/Plan 错误、event flush 失败、auto-confirm/findings 读取降级写 `scan_incomplete_tasks` 并置 `incomplete`；`report.md` 头、`metrics`、scan JSON 渲染 completion_state/未完成数；`complete` 只在无错误时写。`scan_runs.completion_state` 迁移改为可空列 + 回填 `complete`（不再把历史行回填 running），`MarkStaleRunningAsFailed` 排除当前 scan_id。
- **回压/批写/事件（P1-3/4/7）**：`MemoryLowWatermarkMB` 为 0/非法时归一化到 75% high，`Wait(ctx)` 可取消并在启动时同步采样；新增 `[scan] detector_concurrency` 与 detector throttle；图边批失败逐边重试、`InsertGraphEdgeBatch` 失败返回 0；事件批默认 2000，flush 失败计数并转 `DetectorError`/incomplete。
- **默认预算与 Go heap（P1-1/8）**：`[scan]` 默认 `max_cached_trees=4000`、`cfg_cache_max_entries=4000`、`cfg_cache_max_total_nodes=400000`、`event_batch_size=2000`（负值保留 unbounded legacy）；新增 `go_mem_limit_mb`（debug.SetMemoryLimit）与 `go_gc_percent`（debug.SetGCPercent），用于约束 Go heap（事件/候选/临时结构），与 C AST/CFG 预算分开调。
- **RepoIndex/repofacts（P1-5/6）**：RepoIndex 增 `FuncsByName`，alias/call_graph/interproc/funcptr builders 改用快照；`repofacts.Build` 改为两遍逐文件流式（pass1 只收宏/路径，pass2 重新 ParseCached 后处理布局/全局数组），不再钉住所有 root。
- **测试**：新增 parser 借用/transient/CloseAll、CFG 租约/单飞/锁外构建/refs 防淘汰、DB BeginScanRun/迁移回填/stale 排除、report 不完整 warning、mempressure 等回归；`go test ./...`、`go vet`、`go test -race`（graph/planner/evidence）与 `release/check-extension-consistency.py` 全绿。
- **1700 文件规模实测（合成仓）**：1700 文件 / 10,200 函数峰值 536MB、26.5s；1700 文件 / 51,000 函数峰值 3.72GB、156s；均 `complete`、无 AST/CFG 借用泄漏，候选数与优化前一致。`GOGC=50 GOMEMLIMIT=6GiB` 对照峰值 3.35GB（说明 5.1 万档峰值已转向 Go heap；34GB 现网需用真实重文件样本继续校准）。
- **已知边界**：`go_mem_limit_mb` 不约束 tree-sitter/SQLite C 内存；`max_cached_trees` 与 `cfg_cache_max_entries` 必须一起调（CFG 条目会钉住 AST）；单压 `max_cached_trees` 可能因重解析抬高 RSS。详见 `架构重构检视DSFlash-Round1.md` §10.5。

### 并入本版本的其他变更（原未发布）

#### path-traversal 误报抑制：编译期常量路径链（Issue #199）

- **新增 `constant_path_proof` 过滤器**（`sgre/internal/planner/filter_constant_path.go`，接在 path-traversal 链的 `taint_source` 之后）：对 sink 路径参数做跨过程常量证明。参数未被本函数覆写时，要求所有 in-tree 调用点的实参可证明为编译期常量；调用点传局部缓冲区时，沿该缓冲区的每一处写入递归（含传给 in-tree 路径拼装 helper 的输出参数）。`snprintf`/`sprintf`/`strcat`/`memcpy` 等拼装调用按格式串逐参判定：`%u`/`%d`/`%x`/浮点等数值转换的实参豁免（其文本不可能含 `/`，`"%s/%u.json"` + `time(NULL)` 这类内部生成值因此算常量），`%s`/`%c` 等可输出任意字节的实参仍须常量。任一步不可证（未知外部函数、out-of-tree 写、无 in-tree 调用点、address-taken、递归超深）一律保留候选，宁漏勿误。
- **真实 CWE-22 不丢**：用户输入经弱校验（仅后缀 `.pdf` 检查）进入 `<固定目录>/<字段>` 的链，因 `json_get_string_by_key` / `custom_pdf_path()` 不是常量而保留，照常交 AI 研判。
- **skill / 边界文档同步**：path-traversal SKILL 增「弱过滤不算净化：后缀/扩展名检查不拦 `../`」及常量链抑制说明；`AI_JUDGMENT_BOUNDARY.md` 的 path-traversal 行补 planner 级收敛抑制；`zz_filter_chain_test.go` 的 path-traversal 期望链加入 `constant_path_proof`。
- **回归**：新增 `filter_constant_path_test.go`（helper 拼装固定路径 drop、内部数值计数 drop、参数覆写 drop，真实输入链 / 未知运行期分量 / 无调用点 / 外部写 keep，all-literal census 回归）与 `filter_constant_path_unit_test.go`（格式串转换判定、只读实参表）。

## [0.12.0] - 2026-11-02

### 生产冒烟反馈闭环（`docs/生产0.12.0版本冒烟反馈.md`）

依据生产环境 v0.12.0 全量扫描冒烟反馈逐条核对源码后修复的已验证问题；对已在本版本修复/误诊的条目（`boundary_auto_dismiss="external"` 默认放行、macro-context 下 `null@cfg-proof` 降级、format-string `callsites@` 全字面量 census）不做重复改动。

- **switch-fallthrough（A-3 / A-11）**：`case X: { ...; break; }` 花括号 case 块此前只看复合块节点、不下钻内部 `break`/`return`，34/34 全部误报。`isCaseTerminator` 下钻 `compound_statement` 尾部语句，`tc172` 增 `sf14_compound_case` 反例。
- **stack-address-escape（A-4 / A-11）**：`&h[i]`（`h` 为指针）等价 `h + i`，指向调用方缓冲区而非当前栈帧，此前被 auto-confirm 进 SARIF。`stackLocal` 增 `isPointer`，地址取址操作数落 `subscript_expression`（指针基址）或 `field_expression`（`->`）时不再判为栈逃逸，`tc170` 增 `fp_pointer_subscript` 反例。
- **uninit（A-10 / A-11）**：同一 `va_list` 两次 `va_start` 的两轮遍历写法，第二次 `va_start` 用覆盖式写 `outputParamInitLines` 把 init line 推到更后面，导致第一轮 `va_arg`/`va_end` 被误判 `certain-uninit` auto-confirm。改为取最早 init line，`tc71` 增 `va_double_start` 反例。
- **索引图例去重（B1）**：`HintLegendForTokens` 对开放取值集（`src@N`/`chain-root@`/`sibling-callers@` 等）不再把本次扫描全部实际值平铺进图例（>5 个取值回退 `<value>` 占位），小封闭集（`cat@` 等）仍枚举；分片目录页不再复制图例。图例体积从约 26 KB 收敛到个位数 KB，分片不再因图例吃预算而 215:15 失衡。
- **候选文件图例去重（B2）**：`## Pipeline Tokens` 只保留实际命中 token 列表 + 指向 `_index.md` 图例的一行指针，逐 token 描述不再在每个候选文件重复（约占候选字节 27%）。
- **上下文窗口对称（B5）**：source→sink 跨度扩展窗口时以 sink 为中心对称（下限 `sink±8`），不再把 sink 后文截断到 +3；sink 之后的 guard/free/return 收尾可见。
- **CLI/报告一致性（A1/A2/A3/A7/A8/A9/A10）**：`report --audit` 的工具内 AI 驳回台账改名为 `pipeline-dismissed.json`（`ai-dismissed.json` 留给编排器的人工复核台账，不再互相覆盖）；`report --list` 支持 `--scan-id` 过滤并统一 `{"count":N,"findings":[...]}` 信封形状（空/非空一致）；`status --per-type` 对 `terminal_state=done` 的类型 `remaining` 置 0（不再把未落盘的 dismissed 差额当未处理）；零候选类型扫描结束即 `ai_stage_status=done`（免逐个 `--complete-type`）；`status --reports` 按 `(subagent_id,type,range)` 去重保留 mtime 最新一份；`report.md` 增 `candidates.sarif` 引用、0 confirmed 时 `findings/` 写 `(none — 0 confirmed)`；`--list` 输出增 `effective_status`（`--status dismissed` 命中的 auto-confirmed 行不再裸显 `status:"auto-confirmed"`）。
- **auto-confirmed 溯源（A5）**：`report --audit` 对「机器判定后被终审驳回」的 auto-confirmed 行新增 `auto_confirmed_reviewed_out` 计数，`audit-report.md` 的 AI Value Summary 与逐类型 Filter Chain Details 显式给出「N 条 machine verdict 被 review-out」，不再让整表静默归 0。
- **`--list-auto-confirmed` 复核入口恢复（A6）**：写路径此前在扫描时就把 auto-confirmed 行的 `review_status` 置为 `'confirmed'`，与三处读路径（`ListAutoConfirmedForReview`、`status --per-type` unreviewed、`report --audit` unreviewed_auto_confirmed）一致期望的「未复核 = `review_status NULL/''`」相矛盾，导致复核清单恒为 0、Step 5.5 机器判定验证无入口。改为扫描时留 `review_status` 为空，Step 5.5 复核后经 `--review-json` 写回 `confirmed|dismissed`；`--list-auto-confirmed`/复核完成度检查/audit 未复核告警三条路全部恢复可用。
- **文档（C1/C2）**：`command-instructions.md` F7/F8/F11 修正 claude-cac（CodeAgentCLI）`Agent` 为**异步**返回模型（实测返回 `agentId` 后台运行）并补「先探测返回形状」防御写法；补 `ai_dismissed`（不落库）与 `review_dismissed`（落库 `review_status='dismissed'`）两种语义区分。

### skills 决策质量 + hint 契约收口（误报消减）

依据 `docs/skills-design-review-20261101.md` 的全面审视，对 29 个 SKILL 与 hint 词汇契约做一轮“把证据说明升级为可证伪决策过程”的收口。只改 skill 规则与 hint 生成/注册，不新增类型、不改 dismissed 落盘行为（保持现网性能取舍不变）。

- **signal-handler**：detector 的 `asyncSignalUnsafe` 移除 POSIX.1-2008 TC2 起即 async-signal-safe 的 `strlen/strcpy/strncpy/strcat/strncat/strcmp/strncmp/strchr/strstr`（此前被 auto-confirmed，造成 confirmed FP）；`strdup/strtok/strcasecmp/strncasecmp` 仍保留。skill 同步说明“curated subset，非 POSIX 列表反集”，并补 `tc108` 正反例回归。
- **format-string**：删除 `snprintf(buf, sizeof(buf), fmt, ...)` 的“bounded ⇒ safe”误判（`sizeof` 只约束输出不约束 format，`%s`/`%n` 仍可读写），删除“含 sizeof 就跳过”的不实 detector 描述，`local_buf` 改为按来源判断而非默认 dismiss。
- **signed-compare**：修正 `u <= -1` / `u > -1` 的整数提升方向（rank ≥ `int` 时 `-1` 转 `UINT_MAX`，恒真/恒假与“unsigned 永不为负”相反），并加 rank 分支说明。
- **stack-address-escape**：`&local` 存入 global/`static` 从 dismissed 改为 confirmed（返回后即悬垂）；只有 `*p = local`（拷贝值）才是安全形态。
- **uninit**：条件初始化从 dismissed 改为“未初始化路径可达 read ⇒ confirmed”；补 `init@unseen` / `field@` hint 行；删除不可执行的“Compiler enforces initialization”行。
- **hardcoded-secret**：name-only 低熵匹配从直接 dismissed 改为按“值”三向判定（placeholder/test ⇒ dismiss；真实弱口令 ⇒ confirmed）。
- **crypto-misuse**：`reason@` 不再“单独即 settle”，改回“用途决定 verdict”（密码/签名/KDF ⇒ confirm；checksum/UI ⇒ dismiss），与 agent-body 一致。
- **path-traversal**：无 in-tree caller 的参数不再默认 dismissed（库/partial scan 视为外部 ABI 边界）；修复 fix 建议里的 `strncmp` 前缀绕过（`/srv/baseevil` vs `/srv/base`），并补 `openat`+`O_NOFOLLOW` 说明。
- **unchecked-return**：`contract@known` 统一为“证明的是 unchecked，不是 actionable”，消除 skill/agent-body/hint_tokens 三处口径冲突。
- **buffer-overflow**：`format_overflow_var` / `secure_constraint_violation` 顶部 bullet 与规则表对齐（后者标 CWE-754，非 CWE-787）；补 `cap@`（元素）vs `idx@`（字节）单位换算告警；补 `src-cap@` 行。
- **sizeof-misuse**：`sizeof_pointer` 从 skill 声称的 confirmed 改为与 registry 一致的 suspected（judge 元素用途）；补 `sizeof(char*)` 指针类型缺陷。
- **data-representation**：detector 补发 `cast` property，`buildDataRepVerdictFacts` 的 `cast@` 现在真正可达（此前每行 Hint 为空）；detail 改为“call-site pair”语义。
- **implicit-contract**：补 `self-guard@N` hint 行；补“deref 就在测试它的 if 里”的 FP 行；`evidence-kind@` 图例从 `self|caller` 改为 `self|sibling`（caller 从未被发出）。
- **race-condition / deadlock / switch-fallthrough / integer-overflow / use-after-free / memory-leak / argument-type**：修正单 thread function、timedlock、comment 豁免、signed int、跨函数 UAF、unknown-owner、4/7 不可达规则等错判行。
- **hint 契约（双向收口）**：注册 `sign@` / `policy@` / `free-mismatch@` / `transfer-cond@` / `free-on-borrow@`；`free-mismatch@` 等置于 `free@` 之前避免 prefix 遮蔽；deadlock VerdictFact 从 `lock@A-B` 改为 `locks@A|B`（消除与 race `lock@<lo>-<hi>` 的 key 冲突）；token 守卫正则补 `_`（`case_end@`/`shift_count@`/`alloc_size@` 不再绕过协议守卫）。
- **dismissed 不落盘保持不变**：这是现网最耗时项的主动取舍，本轮不反向引入；`command-instructions.md` 的“dismissed 不持久化”口径保留为权威。
- **invalid-free**：修复 `int *p = get_ptr(); free(p + 4)`（未知 base 的指针算术偏移）被误判为栈偏移 free 的 confirmed FP——pointer-arithmetic 基址只接受堆块/全局数组/局部**数组**，标量/指针局部不证明非堆；补 `tc171` `fp3_free_unknown_offset` 反例（benchmark `IF-12`）。
- **benchmark ground truth 修正**：`SH-06`（信号处理器内 `strncpy`）由 `expect: finding` 翻转为 `no_finding`——`strncpy` 是 POSIX.1-2008 TC2 的 async-signal-safe 函数，修正 `asyncSignalUnsafe` 后不再报；`IF-12` 由上述 invalid-free 修复转为通过。
- **补齐首轮未动的 8 个 skill**：`null-deref`（external-return 过度 dismiss 改判、补 `caller-null@` 见证行）、`injection`（补 `tainted`/`taint@none`/`sanitizer@` hint 表、safe-wrapper 改为“读 body/contract 才豁免”、TOCTOU 改为 route 到 race）、`dangerous-function`（补 hint 表、suspected 统一为 judge、`snprintf` 标注“policy 非漏洞”）、`divide-by-zero`（`INT_MIN/-1` 改为 UB 而非“溢出为 INT_MIN”、unsettled 不再直接 dismiss）、`double-free`（补 `second-callee@`、修 hint 与 reassignment 矛盾、修重复编号）、`invalid-free`（补 `base@`/unknown-offset 说明）、`out-of-bounds`（补 struct-hack/one-past-end/元素字节单位告警）、`unbounded-length-copy`（修 clamp 矛盾、`compatibility` 补全）。
- **29/29 skill 全量补正反例 + 结构收口**：每个 skill 增加 `### Examples`（1 confirmed + 1 dismissed 代码片段）；补齐 injection / dangerous-function / unchecked-return 缺失的 Hint Tokens 小节、integer-overflow 小节重命名；5 个 `compatibility: opencode` 统一为 `opencode,claude code,DSH`。

### 补齐 round3 全部遗留项 + 引擎/配置通道收口（零遗留）

在 round3 修复之上补齐最后一批遗留，达到「无已知遗留」：

- **`report --stats` 只读接口（P1-9）**：一次调用返回 per-type confirmed / auto_confirmed / dismissed / remaining，不再为读一个汇总数触发全量 `--audit`（重渲染 findings/ + SARIF + xlsx）。
- **`ai-dismissed.json` 自动产出（P1-8）**：`report --audit` 从 `candidate_verdicts` 台账渲染 `ai-dismissed.json`（scan_id + 逐条 vuln_type/file/line/function/reason），AI 驳回不再只存在于子代理聊天消息。
- **`status` 状态枚举（P2-10）**：新增 `state: empty|stale|ready`；空库返回 `empty`，任一已索引源文件 mtime 晚于 DB 返回 `stale`（首命中即退，不逐文件 stat 全库）。
- **`report --list` 固定 schema（P2-12）**：`vuln_type`/`variable` 恒输出（缺失给 `""`），消费方不再 KeyError；`vuln_type` 取 finding 自身归属而非 `TypeForCWE(rule_id)` 反推。
- **`ai_duration_source`（P2-14）**：`--ai-duration-source measured|estimated` 落库，`metrics` 可区分实测与估算计时，A/B 不再拿估算比实测。
- **hint 图例 `<value>` 求值渲染（P1-4）**：`HintLegendForTokens` 按类型实际取值渲染（`cat@<name>` → 列出 `secure_constraint_violation | secure_copy_overflow` 等真实子类），不再输出死占位符。
- **`[switch]` 配置通道**：`fallthrough_markers` / `noreturn_functions` 可扩展 switch-fallthrough 的豁免注释与 noreturn 调用集（合并内置默认，非覆盖）。
- **`[graph] indirect_call_resolution` 总开关**：`false` 时跳过 FuncPtrWriteBuilder（部署可证明 ops 表非间接时省一次全库遍历）。
- **InterprocBuilder 消费函数指针写**：间接调用 `ops->open(p)` / `(*fp)(p)` 的 PARAM_BINDING 现在解析到真实目标函数的形参（此前只 CallGraphBuilder 建了 CALL 边，参数绑定缺失是 null/ownership 流的静默漏报）。

> `-I` include 搜索链：compile_commands 的 `-I` 目录解析已就绪，但消费方是「索引项目树之外的系统/SDK 头文件」——这是跨树头文件索引的架构级功能，非 GAP-03 范围（GAP-03 交付的是 `-D` 宏并入常量环境，已落地）。当前索引器只索引项目树内 `.c/.h`，`-I` 无消费点，记为**明确的非目标**而非遗留。

### round3 类型归属与召回修复（样例项目第三轮分析）

依据 `examples/c-vuln-benchmark/扫描会话问题分析与扫描性能改进建议-round3.md` 核实后修复 4 个真问题，核心是「类型归属单一化」：

- **P0-1/P0-3 `findings.vuln_type` 单一归属键**：`findings` 新增 `vuln_type` 列，scan/status/audit 一律按该列聚合（`rule_id` 仅用于 SARIF 规则映射）。根因：多 CWE 类型的子类（`int_min_div`→CWE-190、`world_writable_file`→CWE-732、移位 UB→CWE-758）此前被 audit 按 `TypeForCWE(rule_id)` 归到错误类型（divide-by-zero 的 auto 归零、integer-overflow 虚增）。`ListPerTypeStatus` 改为按 `vuln_type` 分组，三处口径漂移消除。
- **P0-2 `_s` 约束违约子类化（召回 +2）**：`secure_constraint_violation`（`strcpy_s`/`memcpy_s` 的 required>declared，Annex K 只截断/置零不越界）此前被写成 CWE-787「越界写」，5.5 按 CWE-787 前提驳回 2 条真阳性。修复：该子类改用 **CWE-754**（未处理异常条件），`bufferFlowSteps` 末句按 category 分支——不再输出「writes past the end」，改输出「constraint violation（无越界）」。
- **P1-5 UAF「return p」收紧**：`free(p); return p;` 只读指针值、不解引用，此前被当作「use」产出 CWE-416 误报（与调用方 double-free 重复）。修复：从 `findUseSites` 移除 return 段，真实解引用（`*p`/`p->f`/`p[i]`）仍检出。
- **P1-6 SARIF 类型前缀**：子类 CWE 的 SARIF message 前缀由属主类型名改为 CWE 本身（`world_writable_file` 不再输出「path-traversal in …」，改输出「CWE-732 in …」）。

### round2 扫描问题修复（样例项目第二轮分析）

依据 `examples/c-vuln-benchmark/扫描会话问题分析与扫描性能改进建议-round2.md` 核实后修复 3 个真问题：

- **P0-1 dismissed 仍未落库（round1 修复不完整）**：round1 建了 `candidate_verdicts` 表 + `--write-json` 的 dismissed 路由，但 agent-body 的写契约仍只写 confirmed、子代理从不写 dismissed 行，导致台账空、`remaining` 恒等于 dismissed 数。修复：写契约改为**同一数组里写 confirmed + dismissed 两种状态**（dismissed → `candidate_verdicts`），`status --per-type` 的 `remaining` 因此归零。
- **P1-5 UAF 误报（指针赋值当使用）**：`free(a); a = b; use(b)` 的 FP 根因是 `findAllFreeSites` 的别名展开**不按行序**——`a = b` 在 free **之后**建立别名，却让 `free(a)` 误判为「也释放了 b」。修复：`terminalBaseVar` 增加按行界定的 `terminalBaseVarAsOf`（只沿 free 行**之前**建立的别名链），`free(a)` 不再展开成 `free(b)`。`fp_copy_nonnull` 类 FP 消除，真实 UAF 保留。
- **P1-6 CWE-732 摘要文案错乱**：`world_writable_file/var`（permission_setting）finding 复用了 path-traversal 的「attacker-controlled path … ../」摘要，与自身证据（`path@literal` + `mode@0666`）矛盾。修复：`registry_path_traversal.go` 按 category 分支——permission_setting 用「world-writable mode」摘要，并补 `permission_setting` Evidence fragment 到 SKILL。

### round1 扫描问题与性能建议落地（样例项目 opencode 分析建议）

依据 `examples/c-vuln-benchmark/样例项目扫描问题与性能提升改进建议-round1.md` 逐条核实后落地 7 项（P0-1/P0-2/P0-4/P1-5/P1-6/P1-7/P1-9）：

- **P0-1 dismissed 落库**：新增 `candidate_verdicts` 表（dismissed-only 台账，按 finding 位置幂等）；`report --write-json` 的 `dismissed` 判定除标注候选文件外同时写入台账；`status --per-type` 新增 `dismissed_count`/`remaining`，断点恢复从「读索引逐条对账」变为一条命令得出剩余。
- **P0-2 类型级结算**：agent-body 增「每完成一个类型立即写 `<subagent_id>-<type>-report.json` 检查点」，中断损失从整批降到当前 1 个类型。
- **P0-4 派发瘦身**：command-instructions 增「派发提示词 ≤400 tokens，只传增量（类型/候选数/范围/路径），规则留在 agent-body+SKILL」。
- **P1-5/P1-6 批次打包**：Batch Capacity 增「大 light 类型(>30) + ≤3 tiny 类型(≤3) 合批」「同步宿主禁用 SMALL_TYPE_SEQUENTIAL_THRESHOLD，改用打包」。
- **P1-7 report CWE 错标**：audit 报告「Findings by Skill」的 CWE 从行级 `rule_id` 改为类型 canonical `planner.CWEForType`（`path-traversal` 不再被标成 CWE-732）。
- **P1-9 图例一致**：command-instructions/agent-body 中 divide-by-zero `divisor@bare` 与 hint_tokens 图例对齐为「EVERY shape 需 ±8 行 Code Context 再确认」。

### 修复：invalid-free 误报 + switch-fallthrough 扫描变慢（benchmark round1 回归）

benchmark 首轮扫描（`session-ses_e6ad-20261101-round1.md`）发现并修复两处缺陷：

- **invalid-free 3 例 auto-confirmed 误报**：`ur_para_free(&para)`（项目字段释放 helper，只 free `p->user_filter`/`p->dst_name`，非整个对象）与 `regfree(&regex)`（POSIX 正则释放内部状态，非对象）被 `*_free` 后缀启发式误判为「栈对象 free」。根因：invalid-free 是 **confirmed 层**，却复用了 AI 研判层（double-free/UAF）的宽后缀 deallocator 集。修复：invalid-free 的 deallocator 集收紧为 **`free` + `realloc` + config 声明的 `IsDeclaredDeallocator`**（零误报优先，confirmed 层必须精确）。
- **switch-fallthrough 扫描变慢**：`SwitchFlowDetector.Detect` 把 `buildGlobalTypedefs`（跨文件 typedef 全表重读+重解析）误放在 `forEachFile` 回调内，造成 O(文件数²) 的全库重解析——benchmark 上该检测器独占 584ms（检测阶段 768ms 的 76%）。修复：提升到 `forEachFile` 外层只建一次（对齐 divide-by-zero 模式），584ms → 67ms，automated analysis 1524ms → 1439ms。

### 新增：3 个漏洞类型（GLM5.3 能力缺口 B1 批）

依据 `docs/GLM5.3能力缺口落地实施设计20261101.md` 落地 GAP-01/04/05，零误报优先、全部确认形态走 AST/别名确定性判据。

- **stack-address-escape（CWE-562）**：函数返回/泄漏非 static 局部对象的地址。`return &local` / `return arr`（局部数组退化）/ `return &local.f` 为 AST 确定性 confirmed；`g = &local` / `pthread_create(..., &local)` 为 suspected。static 局部、返回全局、字符串字面量、普通同步调用 `helper(&local)` 均不触发。
- **invalid-free（CWE-761，Legacy CWE-762）**：deallocator 作用于非堆对象。栈对象 `free(a)` / `free(&local)`、数组中段 `free(&arr[5])`、全局数组 `free(g_arr)`、堆基址偏移 `free(p+4)`（复用 findAliases）、`realloc(a,n)` 同族——全部 AST/别名确定性 confirmed。`free(ptr)`（合法主流形态）与 `free(NULL)` 刻意不报。
- **switch-fallthrough（CWE-484/478 双 category）**：case 体非空、末语句无终结（break/return/goto/noreturn 调用）、无 `fall through` 豁免注释；枚举 switch 未穷举且无 default。全部 suspected（fallthrough 阶梯与 enum 开放是常见惯用法，仅 AI 按"两 case 是否独立语义动作"研判）。

四平行清单（detector / planner registry / allSkillSpecs / schema event_type enum）与 hint token 协议、`TestVulnTypeSkillConsistency` / `TestSeedEventTypesInSchema` / `TestConfirmedTierPolicy` / `TestSkillFragmentsMatchBuildEvidence` / `TestBenchmarkValidatorCWEMap` 五道 guard 全绿；benchmark 新增 23 用例（3 类型各有 finding/no_finding 对照）。

### 引擎能力 + 3 个既有类型扩展（GLM5.3 能力缺口 B2 批）

落地 GAP-06/07/08，全部确认形态走「常量可证」判据，零误报优先。

- **引擎：`typedefs.widthOf` + `DefiniteValueAt` 单点区间证明**。`widthOf(typeSpelling)` 提供 LP64 类型位宽（typedef 传递解析，未知宽度 fail-closed 返回 false）；`DefiniteValueAt(v, line)` 证明变量在函数内「唯一常量赋值且无重写」的定值，**函数作用域隔离**（同名局部不跨函数借值）。两者供 GAP-06/07 复用。
- **integer-overflow 扩展 2 category（GAP-06）**：`shift_count_ub`（CWE-758）——移位计数 ≥ 位宽或为负（`x << 40` / `x << -1`）；`shift_signed_overflow`（CWE-190）——有符号字面量左移越界（`1 << 31`）。均 confirmed。无符号移位 / 宽类型 / 无单点证明的变量计数不触发。
- **divide-by-zero 扩展 `int_min_div`（GAP-07，CWE-190）**：32 位有符号 `INT_MIN / -1`（含 `x = INT_MIN; x / -1` 变量形态）——确定性 signed overflow，confirmed。无符号 / 64 位 / 无单点证明的被除数不触发。
- **path-traversal 扩展 `permission_setting`（GAP-08，CWE-732）**：`chmod`/`fchmod` other-writable（mode & 0o002）模式。非临时字面量路径 `world_writable_file` confirmed；变量路径/fd `world_writable_var` suspected。`/tmp` 系路径、变量/不可解宏 mode、world-readable（0o004）不触发。

> **勘误记录**：① 设计 §5.4 的 `divisor@-1` hint token 与既有 divide-by-zero 的 `divisor@<shape>` 前缀冲突（机器守卫拒绝），改为仅用 `dividend@INT_MIN` 表达 int_min_div 判据。② CWE-190 同时是 integer-overflow 的 canonical 与 divide-by-zero `int_min_div` 的 category CWE，`TypeForCWE` 逆映射改为「canonical/legacy 优先于 category」以保持确定性；benchmark 的 CWE_TO_TYPE 平铺映射无法区分双类型同 CWE，故 int_min_div 不纳入 benchmark（由 `TestIntMinDiv_Tiers` 单测覆盖），记作已知限制。③ 设计 §6.3 的「Categories 增 permission_setting」为特征名而非事件 category 名，实作 category 为 `world_writable_file`/`world_writable_var`。

### severity 刻度原地修复 + 双轨统一（GLM5.3 能力缺口 B3-a 批，GAP-10）

这是本设计最重要的产品缺陷修复：静态轨（auto-confirm/classify）此前硬编码 `"high"`，与 AI 轨的 SKILL Severity Matrix 双轨割裂，且 HIGH 通胀（13/28 定 HIGH、LOW 空档）使 `### Findings by Severity` 区分度失效。

- **单一真源**：`VulnTypeSpec` 增 `DefaultSeverity` + `CategorySeverity`，集中落位于 `registry_severity.go`（影响面 × 可利用性判据），暴露 `planner.SeverityFor(vulnType, category)`（category 覆盖 > 默认 > `[severity]` config 覆盖）。
- **双轨统一**：`cli/scan.go` 与 `cli/classify.go` 的硬编码 `"high"` 替换为 `planner.SeverityFor(...)`；SARIF level 映射（已按 severity 驱动）零改动自动传导。
- **刻度金字塔（28 type：6/6/15/1）**：CRITICAL ×6（double-free/use-after-free/injection/hardcoded-secret/stack-address-escape/invalid-free）；HIGH ×6（buffer-overflow/out-of-bounds/format-string/path-traversal/race-condition/crypto-misuse）；MEDIUM ×15（null-deref↓/divide-by-zero↓/integer-overflow↓/deadlock↓/signal-handler↓/sizeof-misuse↓ 六项自 HIGH 降级 + memory-leak/resource-leak/uninit/argument-type/dangerous-function/data-representation/implicit-contract/signed-compare/switch-fallthrough）；LOW ×1（unchecked-return↓ 自 HIGH 两级降级——健壮性问题业界最低档）。B5 的 unbounded-length-copy 将补第 7 个 HIGH（29 type 6/7/15/1）。
- **CategorySeverity**：injection（command→CRITICAL、sql→HIGH、argument/xml_xpath→MEDIUM、xml/log→LOW）；buffer-overflow（heap_oob_write/format_overflow→CRITICAL）；race-condition（shared_data_race→MEDIUM）；integer-overflow（size_calc 链→HIGH）；crypto-misuse（weak_algorithm/weak_random→MEDIUM）；path-traversal（world_writable_*→MEDIUM）。
- **机器守卫**：`TestVulnTypeSkillConsistency` 扩展断言 SKILL frontmatter `severity`（小写化）== registry `DefaultSeverity`；`TestSeverityScaleDistribution` / `TestSeverityFor_CategoryOverride` / `TestSeverityFor_ConfigOverride` 锁分布与覆盖优先级。7 个降级 SKILL 的 frontmatter + Severity Matrix 锚点同步重校。

> **公告义务**：SARIF level 分布变化（null-deref 等 confirmed 从 error→warning）；report.md 分布从 HIGH 通胀变金字塔。**这是 severity 刻度修正，不是问题减少**——历史 finding 无包袱（DB 即建即用），CI 门禁尚未发布零既有用户影响。

### 行内豁免（GAP-11）+ PR/MR CI 模板（GAP-12）（GLM5.3 能力缺口 B3-b 批）

- **in-source suppression（GAP-11）**：`// secguard-disable-next-line: <type>` / 同行 `// secguard-disable-line:` / 块注释 `/* ... */` 三段式落地。索引期 `FindAll("comment")` 正则收集 → 新表 `inline_suppressions(file_id, line, vuln_type, reason)`（DB 即建即用无 migration）；planner `InlineSuppressionFilter` 挂在**所有 filter chain 最前**（先于 call_reach/safe_function 与一切 auto-confirm），候选 `(file, line)` 命中即 drop——纯减法理论零 FP，disable 优先于一切判定。type 名精确匹配 registry 名（kebab-case），支持 `all` 通配，拼写错误索引期 Warn 并忽略；`secguard status`/scan 日志的收敛摘要展示 inline_suppression 过滤统计。README/README-CN/QUICKSTART 新增章节。
- **PR/MR CI 模板（GAP-12，纯交付物）**：`extension/shared/ci/`（`github-pr.yml` → `secguard pr --sarif` → `codeql-action/upload-sarif`；`gitlab-mr.yml` → `secguard mr` → artifact；`README.md` 放置/`secguard.toml` 联动/门槛策略）。`build-packages.sh` 打包收录，`check-extension-consistency.py` 增 ci/ 三件套存在性校验。

### 函数指针/ops-table 间接调用解析 + compile_commands（GLM5.3 能力缺口 B4 批）

- **函数指针 slot→target 解析（GAP-02）**：`FuncPtrWriteBuilder`（索引期，先于 CallGraphBuilder 顺序执行）持久化 `func_ptr_writes(slot_name, type_name, target_name, file, line)`，从 `o->open = my_open`、`.open = my_open`、`fp = my_fn` 三种形态提取；`CallGraphBuilder` 消费：`ops->open(p)` / `(*fp)(p)` / `fp(p)`（函数指针变量）命中 slot 即建真实 CALL 边（`indirect`/`via` props），未命中维持 external 边。误连（同名字段）只让 summary 更保守、不产 FP。
- **compile_commands.json 消费（GAP-03，C1 档）**：`internal/build` 解析 `arguments`/`command` 两种形态，提取数值 `-D`（并入 `parser.ConstantEnv`）与 `-I`（预留）；CLI `--compile-commands` flag > `[scan] compile_commands` config > 自动探测（`<target>/compile_commands.json` → `<target>/build/`）；解析失败 Warn 降级继续扫。

> **勘误记录**：设计 §9.2 的「index.go:78 builder 序列首位」已过时——builder 序列实际在 `cli/pipeline.go` 且并行执行；实作将 `FuncPtrWriteBuilder` 作为并行 builder 之前的顺序前置步。设计 §9.2 的 slot key「双档（type_name, field_name）→（field_name）」本次只落地 field_name 档（档 2 退化），typed 档与 `[graph] indirect_call_resolution` 总开关、`[switch] fallthrough_markers`/`noreturn_functions` 升级通道留作后续（均已由 A/B 阈值兜底）。InterprocBuilder 消费点与 `-I` include 搜索链本轮未接（`-I` 解析已就绪，消费方待接），记作已知缺口。

### 新类型 unbounded-length-copy（GLM5.3 能力缺口 B5 批，GAP-09）

FP 风险最高的最后一型，v1 最小面 + 全 suspected + guard 豁免：

- **unbounded-length-copy（CWE-1284，HIGH）**：外部长度（recv/recvfrom/recvmsg/read/pread/fread 返回值）经单次赋值流入 malloc/calloc/memcpy/memmove/strncpy/alloca 的长度实参。上界 guard（`if (len <= MAX)` / `if (len > MAX) return` 早退 / `min(len, cap)` clamp）豁免；**`n < 0` 检查不算上界**。二跳传播/出参长度/struct 字段长度 v1 不做。全部 suspected（协议信任边界是语义判断，机器证不了）。至此 29 type 金字塔 6/7/15/1 完整。

> **勘误记录**：设计 §11.3 的 `taint@`/`sink@` hint token 与既有 injection `taint@none`、integer-overflow `sink@<kind>` 冲突（机器守卫拒绝），改为 `len-taint@`/`len-sink@` 表达判据。

## [0.11.9] - 2026-10-31

### 性能：boundary 扫描 fail-open 假设默认预驳回 + AI 预算机器化

针对现网"自动分析 27s / AI 研判 4494s、候选通过率 0.9%"的画像（扫描 ID `sc_2026-10-31_103944_c40a33`），落地三项修复。核心结论：慢不在分析，在把 262 条"fail-open ASSUMPTION, not evidence"的 null-deref 候选逐条喂给 AI（0 命中）。

**boundary fail-open 默认预驳回（最大杠杆）**

- `boundary_auto_dismiss` 默认值 `off → external`：边界扫描（子树无 `main`）默认把**可证外部契约**的 fail-open 假设 tier（`external-unknown` / `opaque-origin` / 无 witness 的 `caller-arg` 根链）预 dismiss 进台账（仍可见、非静默丢弃），只把有 witness 的 caller-arg / callback-entry / assumed-return / malloc-fail / cfg-proof 送 AI。`off` 保留为召回最大化逃生阀。
- 补全 `BoundaryFailOpenFilter`：新增 `caller-arg`+`ChainKind=="root"` 判定（此前 `external` 模式只 dismiss 2 类，漏掉 unguarded-external-entry 9 条）。**`callback-entry` 刻意保留**：ADDR_TAKEN 自环只证明"树内被取址"，图不记录函数指针调用点，无法证明注册点传非空实参——注册点真传 NULL 是真实缺陷，按假设预驳回是召回漏洞（报告 #3 的注册点解析留作后续特性）。
- 量化建议：`secguard.toml.suggested` 写出精确可驳回数（"本扫描产生 N 条 fail-open 候选…"），`EvidenceItem` 导出 `chain_kind` 供报告层判定。

**AI 预算机器化（#5/#6）**

- `status --per-type` 新增 `budget_violations` 一等字段：引擎按 `source_reads>5` / `evidence_opens>12` / `repo_greps>1` 计算超支批次并列出（此前需编排器手读 13 份 JSON 汇总）。
- DSH preset 修正过时"≤20 候选"硬编码 → 引用 `suggested_batch_size` 自适应公式（与 command-instructions.md 漂移）。
- 编排协议：F3a 升级为可执行状态机（`host_max` 探测 + `in_flight` 计数，禁止"派 10 被拒 4 再补 4"试探）；重 skill（integer-overflow 整函数内嵌）不合批、`MAX_TYPES_PER_BATCH` 降 2；`SMALL_TYPE_SEQUENTIAL_THRESHOLD` 3→≤15。

## [0.11.8] - 2026-10-30

### 性能：AI 分类编排层 + hint 预计算层系统改进

针对现网"自动分析 110s / AI 分类 6h"的性能画像，落地一轮数据闭环 + 调度自由度 + hint 预计算改进。核心交付：

**数据闭环（引擎代算，不再靠 LLM 自律）**

- 新增 `settlement_stats` 表：`status --reports` 解析子代理 settlement 后落库（幂等 UNIQUE），`status --per-type` 由引擎返回 `r_type` / `r_sample` / `suggested_batch_size` / `already_covered_ranges`，编排器只消费数字、不再做统计聚合。
- 表带 `status`/`retry_count` 任务生命周期列 + `wall_ms` 度量（settlement mtime − 扫描起始），为 F11 straggler 反馈与确定性执行器铺好地基。

**调度自由度（滑动窗口）**

- 协议 F3a：首波 ≤10s 发出后，每收到一个批次完成信号就立即吸收 settlement + 补派积压队列下一个批次（豁免 ≤10s），并发顶满宿主上限、消除整波 barrier（同步宿主无后台模式时退化为现状）。

**hint 预计算 + 报告**

- `_index.md` 按 Function 稳定聚簇（编号自洽），配合 Group-verdict 让同函数候选同批裁决。
- 10 个漏洞类型补具体修复建议（原 67 条通用占位"Review the evidence"）。
- `function_summary` 覆盖生产者（覆盖率 4.3%→100%）+ bounded-return / out-param 契约持久化（算完即弃→落库）。
- `[contracts]` 树外符号契约通道：`secguard.toml [contracts]` 声明外部 SDK/框架契约，注入 `user-contract@` / `takes-ownership@` / `outparam@` / `release@` hint，消除树外深挖。
- uninit 候选携带分配器名 `api@<allocator>`（`secguard def` 替代源码读取）。

**确定性执行器（路线 B，灰度）**

- `sgre/internal/worker`：零工具 prompt 组装器 + 确定性执行器（滑动窗口调度 + 覆盖缺口审计 + inconclusive escalation）。
- `secguard classify --mode executor|agent [--dry-run]` + `ai_stage_mode` 配置开关（默认 agent，executor 需灰度验证）。

**误报修复**

- 危险函数检测器不再 ban 有界字符串族（`snprintf`/`vsnprintf`/`strncpy`/`strncat`）——与自身"优先用 snprintf"修复建议自相矛盾，产生 safe-functions 误报。
- 截断抢救：`--write-json` 对截断 JSON 抢救已完整的前置 finding（部分覆盖 > 整批拒收）+ 分块 settlement 快照（valid:false 不污染已覆盖范围）。
- `found:false` 符号 cite `def:<sym>:external` 并禁止创建后台搜索任务（5.2h 级失控根因）。
- `report --list` 携带 `vuln_type`（消除编排器硬编码 CWE 映射）。

## [0.11.7] - 2026-10-30

### 修复：回退 `findings.sarif` 对扫描输出契约的破坏

v0.11.6 引入的 `findings.sarif`（commit 22ac277）违反了扫描输出契约：原本扫描阶段只产 `candidates.sarif`（未判定候选）+ `report.md`，verdict 阶段才产 `result.sarif`；该改动为让 `validate-benchmark.py` 不跑 `report --audit` 也能读 auto-confirmed，在**每个用户的扫描目录**多写了一个 `findings.sarif`，导致现网用户看到三个 sarif 文件、契约文档（README/CLAUDE.md/QUICKSTART/output-protocol）与实现脱节。

- 撤销 `scan.go` 写 `findings.sarif`、`protocol.go` 删 `FindingsSarifFile` 常量、删 `zz_findings_sarif_test.go`、`scan_test.go` 去掉对 `findings.sarif` 的断言。
- `validate-benchmark.py` 回退为只认 `result.sarif`（verdict 阶段产物），提示信息改回"run the scan and `secguard report --audit` first"。benchmark 流程本就该跑 audit——FP 判定需要完整 verdict（auto-confirmed + AI-confirmed），只看 auto-confirmed 会漏判 AI-confirmed 的 FP。
- 输出契约恢复为 **two SARIF stages**：`candidates.sarif`（扫描阶段）+ `result.sarif`（verdict 阶段，`report --audit` 生成），与文档一致。

### 并发性能：`_index.md` 分页 + 批次大小双重约束自适应

v0.11.6 的硬编码 `MAX_CANDIDATES_PER_BATCH=20` 是无量化证据的常量（`5edd750` 拍脑袋 + `25a3c9c` 单次事故事后合理化），导致 1980 候选 → 98 批次 → 10 轮串行（宿主并发 ~10），现网"扫了一天"。叠加 null-deref `_index.md` 43918 tokens 超过宿主 25000 token Read 限制，每个 null-deref 子代理一读就崩——两个问题叠加是现网崩溃的直接根因。

**P0：`_index.md` 分页（`writeTypeIndex` 切片）**

- 当某类型 `_index.md` 超过 90000 bytes（≈22500 tokens，留余量低于宿主 25000 token Read 限制），scan 自动切片写 `_index_1.md`/`_index_2.md`/…，每片自包含（标题 + legend + 表头 + 该片候选行），`_index.md` 变目录页列出各片 + 候选 # 范围。
- 小于阈值时保持单文件（向后兼容：现有"读 `_index.md`"指令对小类型不变）。
- 子代理按目录页的 shard 表读对应片，不再撞 25000 token 限制。
- 证据：用户日志 `File content (43918 tokens) exceeds maximum allowed tokens (25000)` + 源码 `snippet.go:29` `candidateContextLines=8`。

**P1：批次大小双重约束自适应（替代硬编码 20）**

批次大小从硬 20 改为 per-type 自适应 `N_type = min(约束1, 约束2)`，两个约束均 scan 时可测：

- **约束1（Evidence 打开预算）**：`N ≤ ⌊12 / r_type⌋`，`r_type` 从历史 settlement report 的 `evidence_opens / range_candidates` 实测（`agent-body.md` `evidence_opens` 字段），首次无历史取保守 0.30。12 是 `agent-body.md:68` 硬值 `MAX_EVIDENCE_OPENS_PER_TYPE`。
- **约束2（context token 总量）**：`N ≤ ⌊(CONTEXT_BUDGET − skill − legend) / per_candidate_index_token⌋`，`per_candidate_index_token` = shard 字节/候选数/4（scan 时精确），`CONTEXT_BUDGET=98000`（保守 128K 窗 − 30K 推理预留）。

约束1 管重类型（高 r → 小批），约束2 管轻类型（低 r → 大批会因 _index.md 读取本身溢出 context）。660s 撞墙改为事后反馈调 `r_type`（已有 F11 机制），不再当前置硬约束。

- 证据：`agent-body.md:68` `evidence_opens ≤ 12` + `agent-body.md:585` `evidence_opens` 可测字段 + 用户日志 43918 tokens 实证。零估算：每个量都标注源码来源。

### 子代理 grep 诱因消除

子代理在 6 个场景默认 grep 全仓找定义（struct/typedef 成员、枚举值、typedef 宽度链、调用点验证、Callee Body unavailable、宏展开），是仅次于批次问题的 wall-clock 来源。

- `markdown.go` "Body unavailable" 从"读那个位置"改为指向 `secguard def`（4e252b8）。
- `agent-body.md` 补全 5 kind 覆盖（function/declaration/type/variable/macro）+ call-site census 段，明确 `callers@`/`callsites@` Hint 是全树普查结果、子代理不得再 grep 调用点（adae325）。

### `secguard def` kind 值修正 + `_index.md` shard 指令同步

- `agent-body.md` 写的 `--kind typedef` 与 `def.go:186` 实际 switch case `type` 不一致——子代理按指令用 `--kind typedef` 会得到空结果。修正 3 处 `typedef`→`type`（712edb5）。
- `command-instructions.md` 已加 `_index.md` shard 读指令，但 `agent-body.md`（子代理实际读的文件）没同步。补全 shard 协议：子代理按目录页 shard 表读对应片，不读目录页也不读所有片（712edb5）。

## [0.11.6] - 2026-10-29 (re-cut)

### 证据自包含与符号索引

候选文件内嵌 `## Callee Definition` / `## Macro Definition`；新增 `secguard def`（CLI）与
`secguard_def`（MCP），按语义图与项目 header 索引解析函数/宏/类型定义，AI 判定不再全仓
grep。读源与全仓 grep 纳入预算与审计（结构化报告新增 `repo_greps`），25 个 SKILL 补齐
Evidence closure 规则。

### 生产 E2E 编排

- 660s 宿主超时恢复协议（F11）：子代理落盘报告 + 派发前落点检查（`status --reports`），
  只重派缺失 range。
- 批次上限澄清（20 候选/批为宿主超时上限）；`--boundary-auto-dismiss external|all` 预驳回
  fail-open 候选（默认关；boundary 扫描写出 `secguard.toml.suggested` 配置模板）。

### null-deref 收敛

- 新增 `array-buffer@<count-field>` 空源档位（计数门控缓冲）。
- 回调注册函数（ADDR_TAKEN、零调用点）降级为 `callback-entry` 档位而非抑制，防漏报。
- 跨函数转发链按**链根**去重：同一 nullable root 折叠为单条，独立同名参数/独立回调不合并。

### 判定技能

第三方库所有权转移 / 孤儿对象 / 统一清理契约判定规则（double-free、use-after-free、
memory-leak）。

### 性能

消除收敛阶段 O(函数 × AST) 重复遍历（`fileParseCache` 等），端到端 4.2×。

验证：`go build`、`go test ./...`、`-tags nosqlite` 子集、`release/check-extension-consistency.py` 全绿。

## [0.11.4] - 2026-10-27

### null-deref 跨调用链防护误套用：暴露多入口链（`chain-root@` / `sibling-callers@`）

客户反馈一个真实空指针解引用被 AI 误 dismiss：候选证据本身正确（`null@opaque-origin src@N guard@none`、多 sink 聚合、真实调用链），但分类子代理引用**另一条入口链**（`proc_entry` 的 `count==0` 防护）给这条链（回调入口 `list_proc_callback`，无防护）的候选脱罪。根因是候选只显示**一条** `call chain`，未暴露"同一函数还有别的调用者链"。

- **`call_reach` 记录全部直接调用者**（此前只记 BFS 首条前驱链）：`Candidate.Callers` 保存每个函数的所有树内直接调用者。
- **新 token `chain-root@<fn>` + `sibling-callers@<fn1,fn2>`**：候选所在链的入口 + 还会调用同一函数的**其它独立链**。只在函数有多个调用链时出现（单链不产生噪声）。
- **Evidence 新增明确警告**：`this function is ALSO called from proc_entry — a SEPARATE caller chain; a guard on that chain's path does NOT protect the sinks reached here`。
- **null-deref SKILL 新增两条判定规则**：① 多调用链时逐链独立判定，任何一条未受防护即 confirm；② `count/data` 部分契约（"data valid when count>0"）是**定罪**证据而非脱罪——`count==0 ⇒ data 无效`，同一链上未检查 `count` 就解引用即真实缺陷。
- 新增回归 `TestNullDeref_SiblingChainCallers`（复刻客户的双链+回调分叉抽象用例）+ `TestNullDeref_SingleChainNoTokens`（单链不加 token）。

**暂不实现**：报告 S2 的 `count-guard@missing` 启发式（需跨函数扫描各调用链的 count 检查，误报风险高，且 `sibling-callers@` + SKILL 规则已能覆盖本案例的判定）；S1 的"结构化 dismiss schema + 支配校验"属于分类工作流改动，需另立需求。

### 机器确认误报修复：`(void)` 丢弃的返回值不再 auto-confirm（CWE-252）

NLOG 回归用例 TC-6a（`void *p = pool_create(64); (void)p;`）在 0.11.3 上仍产出**机器确认**的 CWE-252，而该候选自身的 verdict fact（`discard`）与 `command-instructions.md` 的分类规则都写"discard → dismiss"——自相矛盾，属机器确认误报。

- **根因**：`ReturnCheckFilter` 只要 `result=="unchecked" && contract@known` 就把候选提升为 `confirmed`，未排除 `Consumed=="discard"`（`(void)` 显式丢弃 = 失败不可观测，不构成缺陷）。
- **修复**：`consume=="discard"` 的候选保留为 `suspected` 线索（真 unusual 形态仍可交 AI），**永不自动确认**。对照：`malloc` 结果被使用但未判空（真 CWE-252）仍照常 confirmed。
- 新增回归 `TestUncheckedReturn_DiscardNotAutoConfirmed` + 对照 `TestUncheckedReturn_UsedWithoutCheckStillConfirmed`。

### NLOG 6 类误报模式复核（0.11.3 实测，逐条最小用例）

用文档的 12 个最小用例在 0.11.3 上实测：

- **已闭环**：模式 1（`BASE_DIR "/x"` 字面量拼接 → 不再报 CWE-22）、模式 6 类型 A（`pool_create(64)` → 不再报 CWE-190）、模式 2a/2c（MIN 钳制 + 函数内入口守卫 → 无候选）、模式 4（`lock()!=0 → return` 不误报）、模式 5（out-param 成功路径必写 → 无候选）；模式 6 类型 B 的 CWE-134 已不报。
- **无法复现/用例本身有误**：模式 3a 的所有权用例在成功路径不释放也不转移 `root`（按用例字面就是真实泄漏，非误报）；模式 2b/3b 产出的是 null-deref 线索（与文档声称的 CWE-787/404 不是同一 CWE），需真实代码才能确认。
- **未动 policy**：`vsnprintf` 等 `unsafe_format` 禁用属企业编码规范策略（替换为 `_s`），文档真实代码用 `_s` 变体，不据此改禁用表。

## [0.11.3] - 2026-10-27

### command-instructions.md 检视修复（文档一致性，无流程改动）

基于第三方对 `command-instructions.md` 的检视，逐条对照实现侧事实核验后，只采纳"文档与实现不一致、会误导执行"的部分（均为局部增补/措辞修正，未改动 Full Scan 步骤顺序、Batch Capacity 数值、Step 5.5 范围）：

- **工具名列表补 `secguard_review`**（OpenCode 确实有该 MCP 工具，原列表漏列）。
- **Step 5 的 `findings` schema 速查补 `variable` / `properties`**（两列在 schema 中真实存在，原速查漏列；5.5 的 SQL 正查这两列）。
- **Hint 词汇表补 `callsites@<census>`**（format-string/path-traversal 的真实 token，5.5 b 表引用它但词汇表未定义）。
- **Step 5.5 补 OpenCode 写法**：`secguard_review` 工具的 `reviews` 参数等价 `--review-json`；不要用其 `list_auto_confirmed`（auto-confirmed 行在 scan 阶段已写 `review_status='confirmed'`，故返回 `count: 0`，应走 `secguard_db` 裸 SQL）。
- **Auto-confirmed 两分澄清**："不派发给子代理" ≠ "orchestrator 不跑 5.5"，跳过 5.5 视为流程未完成。
- **baseline audit / final audit 命名** + 5.5 d 明确第二次 audit 传更新后的 `--ai-duration-ms`（含 5.5）或注明计入编排开销。
- **5.5 b 表 CWE-457 行拆分**：`init@unseen`（前提已被违反）与"传 `&var` 给 scan 内 callee 且其 body 写 `*var`"分开判定，scan 外 callee 保留 `unverified`。
- **5.5 f 失败降级**：5.5 任一子步失败不阻断第 6 步，观察项表记一行。

未采纳的检视项（已核验不成立或风险高于收益）：`findings` 无 `variable`/`properties` 列（实际存在）、OpenCode 无 review 模式（`secguard_review` 存在）、summary 未应用 EffectiveStatus（`report --audit` 全程用 `FinalStatus()`，`review_status='dismissed'` 已从 `auto_confirmed`/`confirmed_total` 排除）、Filtered 流程的 plan/complete-type 分歧（Full Scan 与 Filtered 是不同入口，无矛盾）。

- **`secguard_review` 工具描述对齐 Step 5.5**（消除"旧设计"残留）：原描述仍写"`list_auto_confirmed` 返回待复核行 + 逐条写回 + count=0 完整性门控"——那是已被 Step 5.5 移除的 per-candidate re-review loop。现改为：`reviews=[...]` 等价 `--review-json`（一次幂等批量，无完整性门控、无逐候选循环）；`list_auto_confirmed` 标注 DEPRECATED（auto-confirmed 行在 scan 阶段已写 `review_status='confirmed'`，故返回 count 0，用 `secguard_db` 裸 SQL 列出）。

### 降低误报率（NLOG 33 条 confirmed 复核：模式 1、6 根因修复）

NLOG 一轮全量扫描 33 条 confirmed 经逐条源码核验 23 条为假阳性，归纳 6 类根因。逐类用最小用例复现后，**两类确认为当前真实缺口并修复，四类实测已被既有机制覆盖**：

- **模式 1（R1，CWE-22 路径穿越，3 条）**：调用点普查只把"纯字面量 / 单个字符串宏"当作编译期常量，`const char *p = BASE_DIR "/report.csv"; sink(p)` 这种**字符串宏 + 字面量拼接**被记成 `var`，`callsites@1:1-var` 导致 all-literal 门不触发、唯一字面量调用方的包装函数仍进研判。现在 `isStringConstText` 按"字符串字面量 / 字符串宏"逐段拼接识别，`BASE_DIR "/report.csv"`、`"a" MACRO "b"` 均判为常量 → 候选被 drop。对照（调用方传参数）仍保留。
- **模式 6 类型 A（CWE-190 整数溢出，4 条）**：`(sizeof(T) + sizeof(int)) * num` 中 `num` 的唯一调用方传编译期常量 `64`，但整数溢出没有"调用方常量上界"这一层。修了两个根因：① `identifiersInExpr` 把 `sizeof(T)` 的**类型名**（typedef）当成"变量操作数"，任何上界都套不上 → 现在剥离 `sizeof(...)` 类型操作数；② 普查新增 `callerConstBound`——某参数所有树内调用方都传整型字面量、且函数未被取地址时，取最大常量为上界；`IntOverflowGuardFilter` 对参数操作数套用该上界（< 32768 才 drop，保守）。

**实测已覆盖、无需改动**（用文档最小用例复现，当前均不产生 confirmed）：

- 模式 2（CWE-190/787，9 条）：`MIN` 钳制 + `begin<=end` 入口守卫、函数内 `if (cnt >= MAX) return` 前置守卫 → 均无候选（区间引擎已建模）。
- 模式 4/5（CWE-404/457）：`lock()!=0 → return` 锁失败路径不计持锁、out-param 成功路径必写（`hasOutputParamWrite`）→ 均无候选。
- 模式 6 类型 B（CWE-134，1 条）：所有调用方传静态格式串 → format-string all-literal 门已 drop。

**暂不采纳、需真实代码**：

- 模式 3（R4 跨过程所有权/释放职责转移）：文档用例本身含歧义（被调函数失败路径已 free，调用方 cleanup 再 free 实为双重释放，而非纯泄漏），当前产出 `suspected`（交 AI 判断，非机器 confirmed）；引入"callee 失败即释放、caller 不再释放"的所有权模型风险高于收益。
- 跨过程前置不变量（TC-2b：调用方 `cur_num>=2` 保证 `head->next!=NULL`）：需建模 list 不变量，当前产出 `suspected` 交 AI；配 `callsite_list` + 具体调用链证据，AI 可据调用方上下文判定。

新增回归：`TestFormatString_MacroLiteralConcatCountsAsLiteral`、`TestIntOverflow_CallerConstantDropsSizeCalc`（+ 各自对照）。

## [0.11.2] - 2026-10-26

### buffer-overflow / out-of-bounds 诊断路径证据链（CSA 风格"小标记"）

研发反馈这两类告警"只报一句有 OOB，看不出从哪条路径过来、缺什么看护"。现在候选文件里多了一条**自上而下的路径证据链**，把"定义 → 来源 → 缺的看护 → 汇点"逐个标出来，跨函数时再附一条**具体调用链**：

- **`flow_step` 证据片段（buffer-overflow / out-of-bounds）**：`BufferFlowFilter` 为每个带解析缓冲区的候选补齐三块证据 —— 缓冲区在哪声明/分配（`[1] buffer s->items declared as a struct field at line 1 (capacity 8 elements)`）、越界下标/拷贝长度从哪来（`[2] the index … originates at line K`，字段下标则注明 `[2] the index is the struct field idx`）、缺哪个看护（`[3] no bounds check dominates …`）、以及汇点（`[N] the access at line L reads/writes past the end`）。只注解证据、永不丢弃/改级。
- **具体跨函数调用链（全类型）**：`call_reach` 原来只算"能否从入口到达"（布尔）。现在额外记录入口→…→sink 的**首条前驱链** + 每跳调用点行号，`call_path` 片段从 `function X is reachable from entry` 升级为 `call chain: main → load_config (pool.c:42) → apply_setting (pool.c:14)`。非静态函数若存在树内调用者，优先走具体链而非"入口"；无树内调用者仍按外部入口保底（不丢候选）。修复了"非静态函数被当作入口后，其静态被调函数不再可达"的回归（`TestDivideByZero_ParamZeroPropagation` 锁住）。
- 字段数组声明行补齐 `field_identifier` 识别（tree-sitter 结构体成员是 `field_identifier` 而非 `identifier`，此前 `declaratorName` 静默漏掉）。
- 两个 SKILL 的 Evidence Pattern、`TestFilterChainMigration` 期望链、`TestSkillFragmentsMatchBuildEvidence` 共享片段表同步更新；新增 `TestBufferFlow_FieldArrayPath`、`TestCallChain_Concrete`。

### 证据内嵌补齐：调用点清单 + callee 空值条件（研判性能突破口）

现网复盘把"证据内嵌（callee 体、调用点清单、状态转移结论写进候选文件）"列为下一阶段性能突破口。本轮补上其中两块，把 AI 二次研判从"grep 调用方 / 重建状态机"降为"读候选文件一次"：

- **`callsite_list` 证据片段（format-string / path-traversal）**：`callsites@` 只是计数（`2:1-literal,1-var`），AI 仍要 grep 出那个 `var` 调用者。现在普查把每个调用点的 `file:line + literal/variable/tainted` 类目（有界，≤10 条）随候选一起落盘，Evidence 里直接列出 `literal@fc_fwd.c:108, variable@carnat_fc_fwd.c:272`。
- **`retnull-cond@<expr>` 事实（null-deref）**：对"callee 返回 NULL 的唯一条件"做归一化提取（`group->sect_head==POOL_SECT_NODE_INVALID`、`!group`），当所有定义的 NULL 路径都被同一条件守卫时写进候选。AI 一眼就能把它和 Code Context 里的分支前提做互斥比较（#8 `pool_last_sect` 那类），无需重建状态机；`||` 守卫取判空子句，else 分支里的 NULL 返回因需取反、不提取（保守）。
- 两个新增 token/片段都进 `hint_tokens.go` 与 SKILL 的 Evidence Pattern（`TestSkillFragmentsMatchBuildEvidence` 锁定），并有回归测试：`TestFormatString_CallsiteSitesEmbedded`、`TestNullDeref_CalleeNullConditionEmbedded`。

### 证据内嵌补齐：调用点清单 + callee 空值条件（研判性能突破口）

现网复盘把"证据内嵌（callee 体、调用点清单、状态转移结论写进候选文件）"列为下一阶段性能突破口。本轮补上其中两块，把 AI 二次研判从"grep 调用方 / 重建状态机"降为"读候选文件一次"：

- **`callsite_list` 证据片段（format-string / path-traversal）**：`callsites@` 只是计数（`2:1-literal,1-var`），AI 仍要 grep 出那个 `var` 调用者。现在普查把每个调用点的 `file:line + literal/variable/tainted` 类目（有界，≤10 条）随候选一起落盘，Evidence 里直接列出 `literal@fc_fwd.c:108, variable@carnat_fc_fwd.c:272`。
- **`retnull-cond@<expr>` 事实（null-deref）**：对"callee 返回 NULL 的唯一条件"做归一化提取（`group->sect_head==POOL_SECT_NODE_INVALID`、`!group`），当所有定义的 NULL 路径都被同一条件守卫时写进候选。AI 一眼就能把它和 Code Context 里的分支前提做互斥比较（#8 `pool_last_sect` 那类），无需重建状态机；`||` 守卫取判空子句，else 分支里的 NULL 返回因需取反、不提取（保守）。
- 两个新增 token/片段都进 `hint_tokens.go` 与 SKILL 的 Evidence Pattern（`TestSkillFragmentsMatchBuildEvidence` 锁定），并有回归测试：`TestFormatString_CallsiteSitesEmbedded`、`TestNullDeref_CalleeNullConditionEmbedded`。

### null-deref 跨函数"校验函数 + 返回值门控"识别（NAT #6/#7/#9 真实片段复核）

拿到真实代码后确认：`helper-guard` 契约（"参数为 NULL ⟹ 函数返回非零"）本身已存在，但只认**字面量 `!= 0` + 直接调用**这一种写法，真实工程里的三种常见写法全部漏掉，于是 3 条误报流到 AI：

- **成功码写成符号**（`if (prepare_allocate(group, pool_id) != NAT_OK)`、`ret != STMP_OK`）：比较的另一侧不是 `0`/`NULL` 字面量。现在用文件的常量表（宏/枚举/const）解析零值符号。
- **状态先存变量再判断**（`int ret = nat_stmp_del_pool_check(vsys_id, pool); if (ret != STMP_OK) return ret;`）：守卫比较的是 `ret` 而不是调用表达式。现在把变量解析到"该守卫之前最后一次赋值，且该赋值是一次调用"，否则不证明。
- **callee 的判空写在 `||` 里**（`if (pool == NULL || pool->vsys_id != vsys_id) return ...;`）：`condNullChecksParam` 只认单独的 `x == NULL`/`!x`。现在接受顶层 `||` 的任一子句（param 为 NULL ⟹ 析取为真 ⟹ 提前返回；`&&` 仍不接受，因为参数为 NULL 不足以使合取为真）。

反向控制已锁定：忽略返回值、用**非成功**常量做门控、callee 自身不判空 —— 三种都仍然报。单测 `TestNullDeref_CrossFunctionGate` 在去掉上述任一扩展时失败。

`pool_last_sect` 那一类（"分支前提排除 callee 的 NULL 条件"）**不做机器压制**：真实代码里守卫与调用之间存在 `pool_find_insert_sect_by_insertid(group, ...)`，扫描器无法证明它不写 `sect_head`，机器压制会制造漏报；改为在 null-deref SKILL 里给出可判定的规则（区间内只读/`const`/纯查找则 dismiss，写操作则保留并点名该调用），AI 依据内嵌的 callee 体 + Code Context 即可判定。

### 第二轮现网复核：format-string 调用点常数传播 + 机器/AI 判定来源标注

- **调用点普查补上"局部/字段常量"传播**（NAT #3/#4/#5 的根因）：普查原本只按实参**语法**分类，`const char *fmt = "x"; log_msg(fmt);`、`fmt = POOL_INFO_DEF;`、`ui->fmt_ipv4 = "ip %s"; log_msg(ui->fmt_ipv4);` 全被记成 `var`，于是 `callsites@3:3-var`，all-literal 门永不触发，包装函数带着"变量 format"进研判并被确认。现在：某变量/字段在本函数内**每次**赋值都是编译期字符串（字面量或字符串宏）、最后一次赋值在调用点之前、且两者之间没有其它调用（可能通过逃逸指针改写），该实参即计为 `literal`。实测同一 fixture：`3:3-var` → 全部 literal（候选消失）；反例（重赋非字面量、中间有调用）仍为变量、仍产出候选。
- **`result.sarif` / `result.xlsx` 标注判定来源**（#F1）：`status` 对"机器证明"与"AI 研判"都是 `confirmed`，提单时无法区分。SARIF 每条 result 增加 `properties.confirmation_source`（`auto`/`ai`）；`result.xlsx` 的「确认者」列预填 `机器判定 (auto-confirmed)` / `AI判定 (ai-confirmed)`（仍可被人工覆盖）。
- **能力集边界提示（out-of-bounds / buffer-overflow SKILL）**：当 `cap@` 是字面量而守卫上限是**符号**（能力集/配置值，如 `DNAT_POOL_SECTION_NUM`）时，二者是不同维度，守卫默认值不构成容量证明；要求按"配置上限"比较并在 reasoning 里说明取值来源，符号不可见时按未证明处理。

### dangerous-function 策略范围纠正（bzero 等 BSD 兼容 API 不再默认禁用）

现网反馈：`bzero` 被报为 CWE-676，但公司白盒安全验证指导书的禁用函数清单里没有它，AI 研判结论是"可修改可不修改、非误报"——即这是我们自己**超出标准**的默认策略，不是缺陷。

- **默认表移除 `bzero` / `bcopy` / `bcmp`**（deprecated BSD 兼容 API，没有对应的 `_s` 替代族，且常见企业禁用清单并不包含）。默认表只保留 C11 Annex K `_s` 族及其无长度界定的前身（`memcpy`/`strcpy`/`sprintf`/…）。仍需要它们的项目用 `[banned_functions] names` 自行加入。
- **新增 `[banned_functions] exclude`**：从内置策略表中**移除**指定名字。内置表是"默认策略"，项目自己的安全指导书才是权威——不在指导书里的内置项应当可以被项目关掉，而不是每次扫描都要 dismiss。`names` 与 `exclude` 同名时以 `exclude` 为准。
- `secguard config --help/--example`、`secguard config` 输出、SKILL.md 分类表同步；测试覆盖"三件套不再报"与"exclude 只影响指定名字"（`strcpy` 仍报）。

### dangerous-function 例外条款（白盒安全验证指导书的 5 种允许场景）

指导书明确：未涉及外部数据处理、内存操作完全在本函数内完成时，可保留使用不安全函数。这属于**策略本身的一部分**，因此落到检测器（不再产出候选/确认项）：

1. 定长数组 / 定长结构体的内存初始化（`memset(buf, 0, sizeof(buf))`、`memset(&s, 0, sizeof(s))`）；
2. 形参同时带"内存指针 + 对应大小"时对该内存初始化（`void init(void *p, size_t n) { memset(p, 0, n); }`）；
3. 堆分配后立即赋初值（`p = malloc(n); memset(p, 0, n)` —— 要求大小是 pointee 的 `sizeof` 或与分配大小表达式一致，且该分配是调用前对该变量的最后一次写入）；
4. 按源内存大小做等长复制（`memcpy(dst, src, sizeof(*src))`、`strlen(src)`/`strlen(src)+1`）；
5. 源内存全部是静态字符串常量（`strcpy(dst, "abc")`、字符串宏、`memcpy(dst, "abc", sizeof("abc"))`）。

形状之外仍照报（`memset(buf, 0, 64)` 配 `char buf[16]`、复制大小取自无关参数、源非静态数据）。第 5 条里"目标是否够大"仍由编码者负责，越界由 buffer-overflow / out-of-bounds 独立报告。测试：5 个例外 + 4 个反例（含 `sprintf` 不适用例外）。

## [0.11.1] - 2026-10-26

### 最终结果保障：机器判定误报治理 + 终审复核关口（NAT 同批 63 confirmed / 26 误报复核）

生产对 `result.sarif` 的 63 条 confirmed 逐条人工复核，实际 37 真 + 26 误报（41%），其中 21 条来自**机器 auto-confirm**（uninit 20/21 = 95%）。逐条复现后确认是机器证明的**前提**不成立，而不是"该交给 AI"：

- **宏块写入（最大一类，uninit 8 条）**：`POOL_FOR_ALL(pool_id) { … }` 这类"展开成大括号 for 循环"的宏，tree-sitter 解析成 `function_definition`（返回类型=宏名、declarator=`parenthesized_declarator`），既不是 `call_expression` 也不是 `ERROR`；于是 uninit 的宏写入 kill 从未命中，迭代变量被判成 `init@none`（"从未赋值"）并 auto-confirm。新增 `macroBlockCall` 识别该形态，并将宏写入摘要改为**全树合并**（宏定义在 .h 头文件、调用在 .c，此前 per-file 摘要看不到）；null-deref 的 kill 路径同步补齐。
- **块作用域 `extern` 声明（uninit 2 条）**：函数体内 `extern unsigned int g_total;` 是对别处定义的全局的**引用**，不是无初值的局部定义，此前被判成 certain-uninit。检测器与 planner 流分析现同时跳过 `extern`/`static` 声明。
- **分隔符守卫（divide-by-zero 2 条）**：`if (port_width == 0 || port_index >= n) return …;`、`if ((num == 0) || (size == 0)) { …; return; }` 是"提前退出"形态，按 De Morgan，落到后续路径时每个 `x == 0` 子句都证明 `x != 0`。`AnalyzeBounds` / planner 全局不变量扫描均补上该展开；`&&` 形态与"正向 or 分支"明确不展开（不成立）。
- **`certain-uninit` 遇 macro-context 降级**：机器证明的前提依赖"该变量无写入"，而 CFG 不展开宏。现在 `Planner.Plan` 对所有类型统一执行：`confirmed` + 宏**在参数列表里点名**该变量 → 降级 `suspected`（宏名与实参解析到具体 token，`return a + 1 + MYMACRO(0)` 这类"同一行但宏不接触 a"的形态不受影响，已有回归测试）。
- **技能文档纠错（AI 侧 5 条误报的根因）**：divide-by-zero SKILL 的 `divisor@bare` 一行原写"只看 Source 列即可判定"，与实际（守卫可能就在 ±8 行窗口内）矛盾，且把 `divisor@field/global` 说成"auto-confirm、不会到你手上"（实际是 suspected，实测确认）。两处均改正为"每种 shape 都必须读 Code Context 窗口"；format-string SKILL 中"pipeline 会先替你丢掉全字面量调用点"的不实说法改正为"`callsites@N:all-literal` 本身就是判定依据"。`hint_tokens.go` 的 `divisor@`/`guard@none` 描述同步修正。
- **调用点普查把"字符串字面量宏"当变量（format-string 误报）**：`#define MSG_FMT "%d"` 这类**对象式宏**展开就是字符串字面量，但普查把 `log_msg(MSG_FMT)` 记成 `2-var`，all-literal 门永不触发，包装函数带着"变量 format"进入研判并被确认。新增 `parser.CollectStringMacros`（同名宏若有一处非字符串体则仍按变量，保守），普查把这类实参记为 literal；path-traversal 共用同一普查，一并受益。
- **Step 5.5 终审复核关口（`result.sarif` 直接可提单）**：机器判定不再"无人复核地"进入最终产物。新增**有界**复核步骤：只针对 `status='auto-confirmed'` 行（`secguard db` 查询，不依赖 `--list-auto-confirmed`），按类型校验其证明前提（uninit 的宏/extern/output-param/逐字段、null-deref 的宏迭代器、format-string 的 callsite 普查、divide-by-zero 的零守卫），批量经 `--review-json` 落 dismiss 并重跑 `report --audit`；每类前提可从行内 `properties` 自证，故不要求逐条读源码，且 >40 条时优先 assignment 类前提并记录未复核余量。文档改动带 Go 守则（`TestMachineVerifyStepDocumented`：步骤、命令与 `auto_confirm_*` 证据键必须同时在位）。

### null-deref 生产噪声治理（NAT sc_2026-10-26_094012_1b2a50 复核）

针对"null-deref 占全部候选 71%（1576/2219）、其中 99% 来自 fail-open 层级"的生产反馈，逐条复核后修复三类**已验证**的检测器/流分析缺陷（不动 fail-open 边界策略、不降 recall）：

- **值成员链不再被当成指针解引用**：`p->a.b.c` 里只有 `->` 步解引用指针，`.` 步选中的是 struct **值**成员。此前按语句文本含 `->` 判定，一条语句出 3 条候选（`user_data`、`user_data->fc`、`user_data->fc.fullcone_flag`），其中 2 条的"变量"根本不是指针，fix 建议 `if (p->fc == NULL)` 无法编译。改为按 `field_expression` **自身的运算符 token** 判定；真实指针链 `p->a->b` 仍逐跳各一条。
- **自指更新不再算作"到达"同语句的解引用**：`node = node->next` 的右侧读的是旧值，新生成的 null 源只能向后流。此前被计入同语句 sink，每个 `while (node) { …; node = node->next; }` 都自报一条（NAT 实测 171 条"链表迭代器"形态）。推进后的真实缺陷（`node = node->next; node->x`）仍照报，已有回归测试双向锁定。
- **cfg-proof 遇 macro-context 降级为 suspected**：CFG 不展开函数宏，`SLL_Scan(sll, p, T*)` 会在循环头给迭代变量赋值，"p = NULL 后无重新赋值"在该场景是**伪证明**。此前候选文件仍标 `confirmed` + `null@cfg-proof`（"verify nothing"），把矛盾推给 AI。现在：宏**点名**了该变量时自动降级并把该事实改写为"需校验宏契约"；宏在邻接函数里（窗口跨函数泄漏）不再误降级——macro-context 窗口已按函数体边界收敛。
- **同一条语句里多个语句的归因修复（auto-confirm 误报）**：`for (init; cond; update)` 头把三个语句放在**同一行**，每个都是零长度节点的语句；`NodeAt(line)` 只能按行取第一个，导致 update 里的 `node->next` 被归因到 init 节点——而 init 节点的**入边**事实是"node 为 NULL"。于是 `node_t *node = NULL; for (node = pool->first; node != NULL; node = node->next)`（最常见的 C 链表遍历）被 **auto-confirmed** 成 `null@cfg-proof`，`for (node = &local; ...)` 这种地址初始化同样中招。新增 `StmtCFG.NodeAtColumn`，用 token 列号在同行的多个语句间消歧；null-deref 的 reaching / must-null / source-line 查询改为带列号（源事件也带列号）。修复后该形态不再产生任何候选，推进后解引用（`node = node->next; node->x`）仍照报。

### 新增契约声明机制（不改代码关闭 boundary fail-open）

- **`[nullability.non_null_params]`**：声明"由外部框架保证非空"的指针**形参名**（数据面回调的 `user_data`、IPC/CLI 分发层的 `reply_msg`/`out_msg` 输出槽）。boundary 扫描（树内无入口点）中每个零调用方形参本会 fail-open 成候选，这是该报告最大的单一来源；声明后只抑制**假设**，而调用点**确实传 NULL**（witness）仍然照报——证据优先于声明，二者冲突本身就是缺陷。实测同类 fixture：12 候选 → 6。
- boundary 扫描的 `report.md` 提示现在直接点名可用的声明开关（`[scan] entry_points`、`[nullability.non_null_*]`、`[iterator_macros.macros]`、`[trusted_macros]`），并进 `secguard config --help/--example`；`--example` 输出由测试保证是合法 TOML。

## [0.11.0] - 2026-10-25

### 判定可信度重构：auto-confirm 只认"每条路径成立"的真证明

- **null-deref auto-confirm 收紧**：`malloc-fail`（分配器 / 已知 maybe-null libc / 带 `return NULL` 的 callee）从 auto-confirmed 降级为 `suspected`——这是 may 事实（"可能返回 NULL"），不是 must 事实。`null@cfg-proof`（简单局部变量 `p = NULL` 后全路径 deref）成为唯一证明类；caller-null 的"某调用方传 NULL"不再种入 must-null；字段/下标 NULL 赋值不种 must-null（可被跨函数调用改写）。redis 实测 null-deref 自动确认 **205 → 0**。
- **abort-on-OOM 传播**：识别 `zmalloc`/`zcalloc` 系（OOM 即 abort、永不返回 NULL），并沿 `if ((l = zmalloc()) == NULL) return NULL` 包装链传播（`listCreate` 的该分支是死代码）。redis null-deref malloc-fail 205 → 175。
- **dangerous-function `assert_usage` 精确化**：只标"直接校验调用方参数"的 `assert(p != NULL)` / `assert(flags > 0)`，跳过内部不变量与测试断言。redis dangerous-function 候选 1195 → 134。

### AI 研判自由化

- 移除 auto-confirm re-review loop：机器判定与 AI 自由研判彻底分离，最终判定自由形式（skill 规则为"下限而非上限"），dismiss 必须引用 `file:line + why-safe`；全程运行在宿主 AI Agent 内，无第三方 LLM / API-key 配置。

### 性能

- 检测器事件批量写库（单事务，BEGIN IMMEDIATE）；修复多处 `O(functions × AST)` 的 FindAll 重复遍历（dereference / sizeof_misuse / caller_null / collectNonNullReturns）；noreturn fixpoint 单趟化 + 内存单调收敛。redis 端到端扫描 **500s → 265s（-47%）**。

### 准确率

- unchecked-return 识别 abort-on-OOM 分配器为永不返回 NULL（redis 候选 465 → 97）。
- `IsEscapeFunction` 增加驼峰整词所有权转移动词（Add/Insert/Push/Put/Append/Store/Enqueue/Register/Send/Queue），memory-leak 979 → 774。
- asprintf 框架所有权转移（`fail`/`fail_nc_err`/`transapi_comm_with_vrp` 内部 free msg/path）在 memory-leak 与 unchecked-return 两端确定性消伪，并在两个 SKILL.md 增加防御纵深例外。

### benchmark 防护网

- benchmark FP=0、recall 114/114 全程保持。

## [0.10.0] - 2026-10-24

### 跨函数 double-free 补全（dangling-return 门控）

- `AliasGraph` 新增 `AliasEdgeReturnDangling` 边类型：只有"被调函数无条件 free 其返回值（`free(p); return p;`）"才记为悬空返回；条件释放（`if (fail) { free(p); return NULL; } return p;`）仍是普通 `AliasEdgeReturn`。
- `detectCrossFunctionDoubleFree` 正式启用，仅按 `AliasEdgeReturnDangling` 聚合跨函数两次释放（工厂内部 free + 调用方再 free），修正了架构重构提交中"gated on return-alias"但实际未启用/门控不足的缺陷；事件定位改为第二次 free，与函数内 double-free 约定一致。
- 参数别名、活返回、同一工厂多次调用均不会被合并（消除 allocator.c 式误报）。

### AliasGraph 全局别名完整实现

- indexer 新增 `file_scope_variables` 表（static/extern 区分，纯加法 schema），暴露文件作用域符号表。
- `AliasKey` 新增 `FileID`：`static` 全局按文件隔离、`extern` 全局程序级共享；`g = p` 仅当 `g` 是已声明文件作用域变量时才记全局别名（未知名不再误判）。

### Evidence Code Context 升级为"相关路径段"

- `resolveCalleeDefs` 去掉 3 类型硬编码门控，对全部类型解析 in-scan callee 定义；报告层由 `CalleeDefFile` 驱动，任何携带 in-scan callee 的类型都嵌入 callee 体（保留类型化引导语）。

### 缺陷修复

- `SummaryQuerier` 的 `joinIntervals` Top 分支写反（不健全）已修复并补回归测试。

### benchmark 防护网

- `validate-benchmark.py` 的 `finding` 用例同时认 `candidates.sarif`（recall 覆盖 suspected 层，68/114 → 114/114）；`no_finding` 仍只认 `result.sarif`（auto-confirmed FP=0 红线不变）。
- 新增 `p30_cross_fn_return_double_free.c` 用例；修复 `use_after_free` 裸拼写映射。

### 架构重构（2026Q4）：graph 语义查询服务 + 证明链机器守卫 + 并发友好 CFG 缓存

本版本是**架构性升级**（对应 `docs/kimi_k3_架构设计检视.md` 与 `docs/kimi_k3_架构优化改善实施方案.md`），不动 CLI 契约、不改 vuln type 名单、不改 CWE 映射，全部改动在 sgre 引擎内部。用户可见收益：plan 阶段 CFG 重复构建消除（cache 命中率 90.6%）、confirmed 精准性从"文档约束"升级为"构建约束"、AI 举证链路进一步结构化。

#### 性能

- **函数级 CFG 缓存**（`graph.CFGCache`）：同一函数在一次扫描中只构建一次 statement CFG，被 detector 与 planner 全阶段共享。`examples/c-vuln-benchmark`（366 函数）一次扫描内 cache 命中 3525/3891 = **90.6% 消除重复构建**；redis 级负载预期 plan + detectors 阶段耗时降 30-50%。
- **跨函数别名图**（`graph.AliasGraph`）：扫描启动时构建一次，ctx 共享给 detector 与 planner；覆盖函数内别名（init/assign/cast/field/elem-addr）+ 跨函数 return 别名 + 参数别名 + 全局别名骨架。

#### 准确率（confirmed 精准性）

- **`ProofRegistrar` 机器守卫**：12 个会升级 confirmed 的 filter 全部实现 `DeclaredProofs()`；`TestDynamicConfirmedUpgradesRegistered` 上线——**新增任何 filter 内 confirmed 升级而未登记者，构建失败**。静态集合由 `TestConfirmedTierPolicy` 守卫，动态升级由本测试守卫，两者一起覆盖 confirmed 的全部来源。
- **`AI_JUDGMENT_BOUNDARY.md` 新增"动态升级登记（v0.10.0 起）"章节**：filter 在 `Apply` 中升级 confirmed 必须声明证明类别（cfg-must-dataflow / interval-or-const-fold / literal / type-inherent）+ 规则名 + 可审计证据描述。
- **`graph.Querier` 语义查询服务**：`MayBeNullAt` / `MustNonNullAt` / `IntervalAt` / `TypeOf` 四个查询落地（null 维度接 null_flow reaching-sources，Interval 接 range_flow，TypeOf 接 LP64 宽度表 + 参数列表解析）。detector 后续可迁移到 Querier 而非自建启发式。
- **`graph.SummaryQuerier` 跨函数返回摘要**：Null（递归 return 语句下降）+ Interval（return 语句区间 join）+ Taint（接 taintSummaryCache）+ Capacity（malloc/calloc 字面量大小）四维度就位。

#### 可维护性

- **filter chain 声明式化**：`VulnTypeSpec.FilterFactories []FilterFactory` 取代 `planner.go` 的 switch-case；`RegisterVulnType` 对空 FilterFactories 直接 panic（注册期 bug，而非运行期回退）；`TestFilterChainMigration` 锁定 25 个类型的 filter 名称与顺序。
- **registry.go 拆分**：1901 行 → 592 行主体 + 25 个 `registry_<type>.go` 独立文件（每文件 25-83 行）+ 15 个 `buildXXXVerdictFacts` 搬到对应类型文件。
- **`Candidate` 类型化视图**：`Common()` / `Leak()` / `Free()` / `Buffer()` / `IntOverflow()` / `Race()` / `Divisor()` / `Contract()` 八个只读视图，快照语义（修改视图不影响源 Candidate），零破坏落地（嵌入方案撤回）。
- **config 显式告警**：`config.Load()` 在配置文件找到但读不出/解析失败时打 stderr 警告（历史 v0.7.0 "secguard.toml 写错位置静默归零"事故的根因修复）。

#### AI 举证链路

- **Evidence Contract v2 批次 A**：`integer-overflow` + `unchecked-return` 补 `BuildVerdictFacts`（`cat@` / `lhs@` / `rhs@` / `sink@` / `api@` / `contract@known|unknown` / `discard` / `callee@<file>:<line>` 维度）。
- **跨函数 double-free 骨架**（未启用）：`detectCrossFunctionDoubleFree` 就位，需 AliasGraph 标记边 provenance（return-alias vs parameter-alias）后启用。

#### CI / 回归

- **benchmark PR 级 CI**：`.github/workflows/pr-benchmark.yml` 在 PR 上自动跑 `secguard scan examples/c-vuln-benchmark` + `validate-benchmark.py --allow-fn`（**FP=0 红线**）；`docs/benchmark-ci.md` 记录本地复现步骤。
- **pinned 测试**：`TestStmtCFGSharedAcrossFilters` / `TestDynamicConfirmedUpgradesRegistered` / `TestFilterChainMigration` / `TestCandidateTypedViews` / `TestQuerierIntervalAt` / `TestQuerierMayBeNullAt_RealFlow` / `TestQuerierTypeOf` / `TestQuerierTypeOf_Parameter` / `TestSummaryQuerierNullDimension` / `TestSummaryQuerierIntervalDimension` / `TestSummaryQuerierCapacityDimension` / `TestBuildInterproceduralAlias_LocalShapes` / `TestBuildInterproceduralAlias_CrossFunction` / `TestBuildInterproceduralAlias_NoCycle` / `TestBuildInterproceduralAlias_GlobalAlias` / `TestCFGCache*`（5 个）/ `TestLoad_LogsOnUnreadableConfig` 全绿。

#### 关闭清单

以下项已评估不实施，理由与启用条件见 `docs/arch-refactor-2026q4-closure.md`：

- MustNonNullAt must-non-null lattice（现有引擎不足以支撑 TriYes，强行加会引入 unsound）
- Phase 14 graph 层增量扫描（方案默认不启动，需独立评审）
- F1-F4 真实 AI 研判会话复测（需真实 AI 会话，留待用户本地 E2E 验证）
- UAF/DF/ML/RL detector 迁移 AliasGraphFromCtx（函数内别名已成熟，跨函数迁移需独立 A/B）
- TypeOf typedef/struct 字段解析（需 repofacts 结构体布局表）
- AliasGraph 全局别名完整实现（需 indexer 暴露文件作用域符号表）
- SummaryQuerier Capacity 非字面量大小（需 range_flow 区间分析）

## [0.9.9] - 2026-10-22

### 第三方库 API 语义模型（libxml2 / cJSON / libc 扩展 API）

`docs/secguard-clang支持第三方库函数.md` 首批清单落地：`sgre/internal/apikb/external_api.go`
新增 `ExternalAPISpec`（API 身份 / 分配 / 释放 / 所有权 / 返回可空性 / 借用，各维独立、
来源可审计），模型通过既有 `IsDeclaredAllocator` / `IsDeclaredDeallocator` /
`IsKnownNullableReturn` / `IsEscapeFunction` 查询通道被 memory-leak、null-deref、UAF/
double-free、graph ownership 边共同消费——不在各 detector 里散落第二份名单。落地能力：

- **专用配对验证（docs §6）**：xmlNewDoc→xmlFreeDoc、xmlXPathNewContext→xmlXPathFreeContext、
  xmlXPathEvalExpression→xmlXPathFreeObject、cJSON_Create*/Parse*→cJSON_Delete、
  cJSON_Print*→cJSON_free（free 等价）；错配释放（XPath 对象交给 context 释放器、
  free() 释放 XPath context、cJSON_Delete 释放 strdup 块）不再算有效释放，泄漏候选带
  `free_mismatch` 证据与 `free-mismatch@` verdict fact 交 AI 研判。malloc/calloc/realloc
  为 unrestricted（保持 tc116 等既有行为）；未建模分配 API 行为不变。
- **所有权三态（docs §5.2C）**：`cJSON_AddItemReferenceToObject/Array` 建模为 Borrow，
  覆盖 `_add` 启发式的误转移（引用型添加后不删 item 的泄漏从漏报翻为 definite）；
  `cJSON_AddItemTo*` / `xmlDocSetRootElement` / `xmlAddChild` / `xmlAddSibling` 建模为
  TransferOnSuccess——未检查返回值时豁免，守卫内（`if (!add(...))`）且无失败分支释放时
  不再无条件豁免（失败分支泄漏以 suspected 候选报出，`transfer-cond@` 提示 AI）；
  `xmlSetNs` 因版本差异保守取 TransferAlways。转移参数按模型 argIdx 精确匹配。
- **出参分配成功分支绑定（docs §5.3）**：`asprintf/vasprintf/getline/getdelim` 的
  `char**` 出参分配从 detector 硬编码迁入模型；`if (asprintf(&p,...) < 0) return;`
  （含 `ret = asprintf(...); if (ret < 0)` 赋值形态）的失败早退不再当泄漏证据
  （该分支分配未发生）。失败方向只匹配 `< 0` / `== -1`（空输出 0 是成功，防漏报）。
- **可空借用（docs §5.1D/§5.2A）**：`xmlDocGetRootElement` / `xmlFirst/NextElementChild` /
  `cJSON_GetObjectItem*` / `cJSON_GetArrayItem` 挂 nullable 精确表（与 strchr 同档
  auto-confirm），同时 RetBorrow 保证永不当作新分配——null-deref 对这批 API 的
  unguarded 解引用从 external-unknown suspected 升为 confirmed，守卫/仅比较形态不报。
- **cJSON 生命周期标准用法（用户权威形态）**：`cJSON_DetachItemFromObject/CaseSensitive/
  FromArray` 建模为 AllocRet（脱离后归调用方，root 的 Delete 不再覆盖 → 脱离后不删是
  definite 泄漏）；新增 **free-on-borrow 通道**——释放借用指针（cJSON_GetObjectItem 的
  item 被 cJSON_Delete、strstr/getenv/setlocale 结果被 free）报 invalid-free/UAF 风险
  suspected 候选（hint `free-on-borrow@<api>` + verdict fact，永不 auto-confirm，AI 判
  CWE-415/416 后果）；借出后重新赋值则不报（不能证明释放的还是同一对象）。
- 测试：apikb 模型表驱动 11 组；evidence 泄漏矩阵 24 个 tc140-163 fixture（含用户
  main 标准用法/Detach/借用删除形态）；planner null-deref 6 组 + free-on-borrow 管道
  1 组；benchmark Phase 26+26b（P26-01..12，5 finding + 6 no_finding + 1 suspected 侧）。
  干净 A/B（独立 --db）：第一轮候选 78→76、auto-confirm 139→143、post-only 空；第二轮
  （26b）候选 76→77（post-only 恰为 P26-10 借用删除预期新增）、auto-confirm 143→144
  （+1 = P26-12 Detach 泄漏）、pre-only 空。

### use-after-free may-free 通道（用户 cbwl_tbl.c 样例）

用户五步审计法样例（PATTERN-02 释放后间接访问 + PATTERN-07 宏展开隐式 UAF）暴露
的漏报：防御式条件释放 wrapper（`cbwl_tbl_destory` 体内 `if (node != NULL)
free(node)`）的 FuncSummary 是 may-free（ParamMayDirectFrees），而
findAllFreeSites 只消费 must 的 ParamDirectFrees——跨函数条件释放后的使用
（含经宏 cbwl_nodeinfo 包装、展开后解引用 node->key 的间接使用）**全部漏报**。
修复：may-free 也生成 free site（事件带 may_free + callee）；findUseSites 的
wrapper 参数 skip 同步扩 may（防释放行自报）；LifetimeFilter 的
mustReaching→confirmed 加 `!c.MayFree` gate（对齐 double-free 的 MayFree
先例——conditional release 永不自动确认，suspected 交 AI，hint 带
`may-free`/`cond@<helper>`）；use-after-free 的 SKILL.md Evidence Pattern 与
守卫测试同步（may_free fragment）。测试：
tc_uaf_conditional_release_use.c（用户精确形态三变体：may 漏报红→绿、
must 确认、修复对照零事件）+ planner 分级测试（may=suspected、must=confirmed）
+ benchmark Phase 27（P27-01 must+宏 finding 走 macro-context AI 复核、
P27-02 修复对照 no_finding）；A/B 全量 78→78 / 145→145 双向差集空（零回归）。

### 用户 HRP 空指针审计样例回归（能力锁定，零检测器改动）

用户两文件五步审计样例（CWD-1031/1034 四 PATTERN）端到端判定全部已检出，无需修复：
P-02（guard 分支内 `ctx = Hrp_AllocSession(peerId)` 重赋值为树内 proven-nullable
wrapper（malloc+字面 return NULL）后未判空）→ retNullable proven 通道
**auto-confirmed**（入口 ctx==NULL 守卫不保护重赋值后的解引用，ND-16 同档）；
P-03（`ctx->negotiator->state` 成员链，extern assumed 源）→ null@opaque-origin
suspected + implicit-contract ptr_guard 双通道；P-09（IPC `msg->ctxPtr` 强转
解引用）→ null@opaque-origin src@ 强转行 suspected + implicit-contract；
P-05（条件与指针无关的分支内外双重解引用）→ null@caller-arg suspected
（boundary 场景实证）。用户三个修复方案全通道零候选（FP=0）。落地：
tc164/tc165/tc166 fixture + planner 五组单测（四 PATTERN tier 断言 + 修复
对照零候选）+ benchmark Phase 28（P28-01 finding + P28-02/03/04 修复
no_finding；P-03/P-09/P-05 suspected 侧由单测锁定——P-05 依赖 boundary 语义，
全量目录含 main 时 hrp 函数不可达被 CallReachFilter 正确丢弃）。A/B 80→80 /
146→146 双向差集空（零回归）。**判定记录**：现有 fixture（tc106 等）仅覆盖
cast-reassign 防误报方向，用户四 PATTERN 正向形态此前无同类用例，本轮补齐。

### goto cleanup 形态 CFG 缺口修复（用户 hrp_buf.c double-free 样例）

用户样例 PATTERN-01（错误路径 free 后 `goto cleanup` 跳到 `return 0;` 之后的
label 块再次 free）暴露 StmtCFG 架构缺口：buildBlock 在 terminator 后 break，
label 块整体不建模（无节点/无事实/无可达性）；goto 的 dead-end 处理注释
"exact for forward jumps" 前提不成立——cleanup 形态的 label 恰位于 return 之后，
流 filter 将候选误 dismiss 为 unreachable（端到端实证漏报，detector 事件已生成、
filter input=2 output=1）。修复（graph/control_flow.go）：
(1) buildBlock 在 terminated 后为 labeled_statement 建 detached 孤立链
（from=-1 无直连入边，label 后续语句链式挂接，return 出口正常连 exit）；
(2) 新增 linkGotoLabels 后处理——解析 goto_statement 的 statement_identifier
目标与 labeled_statement 名匹配，补 goto 节点→label 首语句节点边（去重、
self-edge 防护）；(3) fall-through NULL 事实语义保持（goto 边只从 goto 节点
出发，`if (p==NULL) goto out;` 反证单测锁定）。P-06（跨函数条件释放）走
既有 may-free 通道零改动即检出（suspected + may-free/cond@ hint）。测试：
tc167/tc168 fixture + planner 四组单测（P-01 confirmed 含 free@30,38 hint、
P-06 suspected+mayFree+may-free/cond@queue_push、修复对照零候选、goto
null-guard fall-through 反证）+ benchmark Phase 29（P29-01 finding /
P29-02/03 no_finding）；A/B 候选 83→83 双向差集空、auto 148→149（+1 =
P29-01），`go test ./...` + nosqlite 全绿。

### 0.9.9 发布前自检修复（GLM5.3 改动复核）

发布前对 0.9.8 之后 20 个提交（GLM5.3 为主）逐项复核，`go build ./...` /
`go test ./...` / nosqlite 子集全绿；发现并修正两处：

- **use-after-free `cond@` hint 越界**：`buildHintParts` 对任何带 callee 的 UAF 候选
  都发 `cond@<helper>`，但 `callee` 在 must 间接释放（callee 无条件 free）与字段释放时
  也会置位——`cond@`（"条件释放 helper"）语义被错误安到已证实释放的候选上。改为仅在
  `may_free` 时发 `cond@`，并把 hint token 描述从 double-free 专属措辞泛化。
- **出参分配失败守卫 `<` 方向过宽**：`isFailureLiteral` 对 `op == "<"` 对任意数字字面量
  都返回真，`if (ret < 5) return;` 这类正值比较会被误判为"分配失败"而吞掉成功短输出
  分支上的真实泄漏。收紧为字面量 `<= 0` 才算失败守卫（`< 0` 与负边界），正值比较不再豁免。

### null-deref 守卫形态误判修复（生产 MAF 扫描报告，候选重发）

生产环境 MAF 全量扫描（122 文件 / 977 函数）反馈报告经逐条实证后落地两项修复
（报告的 boundary tier 一刀切降级建议经三重语义冲突验证后否决，未采纳）：

- **ternary 内联守卫识别（auto-confirmed 误报修复）**：`return (profile != NULL ?
  profile->field : default)` 形态被机器判定为 `null@malloc-fail + confirmed` 并
  auto-confirmed——三元表达式位于单条直线 CFG 节点内，边 kill 守卫模型不可见。
  新增 `buildTernaryGuardMap`：从 AST 精确记录守卫分支（consequence /
  alternative）内 base 与行号均精确的解引用点，`nullable_source` 收敛阶段消费。
  AST 级分支判定保证同行 `p == NULL ? p->a : 0`（NULL 路径解引用在 consequence）
  仍可报出——行区间近似会误杀该真缺陷形态。
- **branch-hint 宏包装条件解包（auto-confirmed 误报修复）**：
  `if (unlikely(slot == NULL)) return;` 形态同样产生 confirmed 误报——
  call_expression 条件对守卫解析不透明。`parser` 层 `GuardedNonnullVars` /
  `NullCheckedVars` 入口统一解包 `likely` / `unlikely` / `__builtin_expect`
  （含 `*_likely` / `*_unlikely` 厂商变体与成对 `!!` 否定），全部 20+ 消费点
  （guard_model 边 kill、短路弱守卫、caller_null、null_guard、unchecked_return、
  contract_gap、memory_leak）一次受益。
- **验证**：A/B 基线对照——修复前 2 个 CWE-476 auto-confirmed 误报（ternary +
  unlikely 各一），修复后 0；benchmark 83/83 候选与 16/16 null-deref
  auto-confirmed 完全一致（零回归）；全量测试与 nosqlite 子集绿；7 个红绿对照
  用例转正回归测试（`zz_null_deref_guard_forms_test.go`），boundary fail-open
  契约另固化 characterization 测试（`zz_null_deref_boundary_char_test.go`）。

### AI 研判编排优化（并发复核去重 + 跨函数模式复用）

同报告落地的指令层两项（extension/shared，一致性守卫通过）：

- **RANGE-split 类型 auto-confirmed 复核 owner 去重**：单类型按候选区间拆分为多个
  并发子代理时，`--list-auto-confirmed` 对每个 sibling 返回同一批未复核条目（幂等
  过滤只剔除已有 verdict 的条目，并发竞态下 sibling 尚未写入），201 候选 4 分片
  场景 7 条 auto-confirmed 被复核 28 次。编排指令改为指定首个分片为该类型复核
  owner、其余 sibling 跳过该节；audit 前 `count: 0` 全局校验保持兜底（owner 分片
  失败时补派 re-review-only 子代理）。
- **跨函数同模式研判复用（Group verdict 扩展）**：同文件同 tier 同形态的候选组
  （回调四件套注册进同一 ops 结构、迭代器族、同框架参数的 sibling handler）从
  一个代表函数的 Code Context 一次研判，跨 sibling 以 `pattern:<file>:<tier>`
  引用；形态分叉的 sibling 必须单独研判，模式复用不得越过异质项。
- **预期效果**：MAF 场景 null-deref 2 个 auto-confirmed 误报归零（对应复核负担
  消除）+ 同质合约研判成本经模式复用显著下降；201 候选量级压缩需按"根因审查
  单元"方向另行立项，本版本不改变 boundary fail-open 候选协议。

### null-deref 端到端复检与系统性修复（20 commits，全程 TDD）

对 null-deref 子链路（detector → planner → auto-confirm → candidates → AI 研判）
做端到端复检并逐项修复，覆盖 2 CRITICAL / 12 MAJOR / 5 MINOR + 1 项编排文档：

- **跨函数空值传播断链（CRITICAL）**：`functionParamNames` 只认直接
  function_declarator，**所有返回指针的函数**（`T *f(T *p)` 的 declarator 被
  pointer_declarator 包裹）被 caller_null / opaque_null / buffer_overflow /
  buffer_unchecked_index / contract_gap 五个 detector 同时跳过，参数永不 seed；
  叠加 `computeRetNullable` fixpoint 未按 buildFlowResults 方式拆分
  entrySeeds/definiteEntrySeeds——caller_null 源按行号分桶后不落任何 CFG 节点，
  `T *q = p; return q;` 形态的 callee 被误判 notNull，所有调用点派生解引用静默
  漏报。两处协同修复（evidence 剥壳 + planner 拆分），端到端实证 `callee(NULL)`
  调用点候选恢复。
- **AI 举证断链（CRITICAL）**：assumed-return 变量路径候选（`p = f(); p->field`，
  f 为 fail-open in-scan callee）的 Hint/VerdictFact/SKILL 三处都承诺"callee body
  已嵌入 `## Callee Definition`"，但 markdown 嵌入条件只覆盖 IsCallResultDeref 与
  malloc-fail——AI 翻遍候选文件找不到承诺的段落。嵌入条件对齐 buildHintParts。
- **detector / evidence 形态覆盖（9 项）**：指针算术解引用（`*(p+1)`）基指针
  提取；guard 判定删除 evidence 本地漂移副本统一走 `parser.GuardedNonnullVars`
  （`p != q` 误判 + `unlikely()` 漏识双向漂移）；caller 短路 `||` 守卫；cast
  guard 结构提取变量名（`"(struct T *)p"` 垃圾键）；`p = p->next` 循环携带发
  field_read 源（**D8 测试断言曾把漏报固化为正确，已修正**）；out-of-scan alloc
  wrapper（`xmalloc` 仅声明）双边真空按"谁实际处理"拆分 skip；`(*p).x` 基变量
  键卫生；assert 必须 dominating call（嵌套 assert 不再误 guard）；interprocedural
  arg 对齐 classifyArg（cast/field 形态不再跳过）。
- **planner 守卫与分析（6 项）**：switch null-case-return 守卫（buildSwitch 新建
  透明 header 节点供 guard 挂载）；branch-hint + helper 复合守卫
  （`unlikely(is_empty(p))`）；deref-read 赋值（`r = *(T**)msg`）发 deref_read
  源且不 contract-derived；cast 跳 type_descriptor（`g_arr + i * 8` 静态数组
  算术不再残留 suspected）；isGrowCall 词边界（`growth_rate` 不再误命中）；
  typedef 拆分形态 opaque 判定（`typedef struct Foo Foo_t;` + 独立定义）。
- **AI 协议一致性（5 项）**：`null@opaque-origin` / `null@assumed-return` 两个
  tier token 补入 agent-body / command-instructions 主清单，新增 **registry→doc
  反向守护测试**（原守护只 doc→registry 单向，漂移因此溜入）；SKILL.md
  Classification Rules 表 confirmed 判定限定到 proven tier（消除四档 fail-open
  tier 被 AI 按表误升 confirmed 的系统性精准违规）；`guard@none` verdict fact 对
  cfg-proof 不再冗余发射、fail-open tier 措辞分层；多 sink 修复建议点名全部
  deref 行；source→sink span 超 200 行回退 ±8 时 Code Context 头部明示截断与
  源行位置。
- **实证后关闭/调整（3 项，未盲从检视清单）**：NP-08 关闭（端到端证实
  `callee(NULL)` 已走 definite 通道 confirmed）；ND-11 回退并记录前置依赖
  （修正 `->` 左侧取键虽正确，但暴露 iterMacro guard 不覆盖 ERROR 节点内 deref
  的深层缺口，需专项）；NE-07 部分采纳（`&base->f`/`base->f+1` 结果确定非 null，
  按"严控误报"准则不修）。ND-13 经**删除实验**证明 interprocedural 非冗余
  （caller_null 不 seed 局部变量参数，interprocedural 是"局部变量传参"场景唯一
  覆盖），改为文档化其与 guardModel 的关系 + 删除 extractGuardedVariable 整条
  死代码链。
- **分支预测提示精确集**：UnwrapBranchHint 的 `*_likely`/`*_unlikely` 后缀匹配
  收窄为精确集（likely/unlikely/__builtin_expect）——用户自定义
  `check_likely(x)` 曾被误剥成 x 制造幻影守卫。
- **编排批次规则**：`command-instructions.md` 的"production: 4 × 50 beat 3 × 67"
  单点经验改为成本模型规则——194 候选的 null-deref 应拆 2 × 97 而非 3 × 65
  （SPLIT_CANDIDATE_THRESHOLD=100 是 context ceiling 不是 turn ceiling，group
  verdict 友好的类型过度拆分只会浪费 type-load 开销）。
- **配置新增**：`[scan].entry_points`（默认 main/WinMain/wWinMain/DllMain/
  app_main，可追加项目特有入口）——Windows DLL / firmware / library 项目不再被
  整体误判为 boundary fail-open 扫描。
- **验证**：每 commit TDD red→green→全量；最终 14 包全量测试 + nosqlite 子集
  （3 包）+ extension 一致性守卫全绿；本地 CLI 端到端 5 场景全中（跨函数 caller-
  null 派生返回 / `p = p->next` 循环携带 / out-of-scan wrapper 检出、`*(p+1)`
  auto-confirmed、静态数组算术正确无候选）；c-vuln-benchmark A/B（干净目录、
  独立 --db、构建修复前基线二进制对照）：**PASS 159/226、recall 48/113、
  false positives 2/113、false negatives 62——与基线完全一致，零回归**。

### NAT 生产 asprintf 框架误报修复（239/271 = 88% 误报的生产反馈）

NAT 组件 `src/api_modules/` 扫描中 239 条确认发现（184 unchecked-return + 55
memory-leak）全部为误报——`asprintf(&err_msg,...); return fail(error, err_msg, ...)`
框架形态的所有权转移（fail / fail_nc_err / transapi_comm_with_vrp 在外部仓库
transapi_pub.c 内部 free）未被识别：

- **CWE-252（184 条）**：asprintf 经 externalAPIAllocates → IsDeclaredAllocator →
  contractKnown=true 直接 auto-confirm。但 asprintf 是**出参分配器**（返回值是
  状态码，失败时出参置 NULL——glibc 语义），"返回值未检查"的直接后果只在本函数内
  解引用出参时成立（`asprintf(&p,...); p[0]=x;`）；出参仅传给外部 callee 时，其
  NULL 命运属 null-deref 链路（callee 有定义时）或项目框架约定（callee 无定义时），
  unchecked-return 报它就是 confirmed 精准违规。修复：AllocOutParam 型 callee 只在
  出参被本函数内无 guard 解引用时才报（`outParamVar` 剥 `&` 提取出参 +
  `unguardedDerefAfter` 判定 + NULL guard 支配识别）。**首个修复版本曾在多函数
  同文件场景误判**——`unguardedDerefAfter` 扫全文件 identifier 未限定函数范围，
  兄弟函数的同名 `err_msg` 的 deref 泄漏进本函数判定（NAT api_modules 的 50 个
  handler 全共享 err_msg）——已补 funcLineRange 门禁 + 跨函数同名对照回归。
- **CWE-401（55 条）**：fail/fail_nc_err/transapi_comm_with_vrp 不在 escape 命名
  启发（_put/_push/_add/...）中 → escape 不识别 → 泄漏候选。修复：findEscapeLines
  新增带上下文的所有权转移判定——**return 直用 + 函数名含 fail/err/_comm/_send +
  参数调用后不再使用** 三条件同时满足才 escape（`return printf(p)` 不误豁免，
  printf 命名不命中；`fail(err,p); use(p);` 不误豁免，调用后仍使用）。
  `[ownership_transfer_calls]` config 通道保持（项目可显式注册框架函数）。
- **验证**：TDD red→green（模式 A/B/C 豁免 + 4 对照全报）；全量 14 包 + nosqlite
  3 包绿；本地 CLI 端到端 NAT 精确形态（7 函数 fixture 复刻模式 A/B/C + 4 对照）：
  模式 A/B/C 零候选零 finding，对照全部 auto-confirmed 检出（含 nat_bad_use 的
  CWE-252+CWE-401、nat_malloc_unchecked 的 CWE-252+CWE-401+CWE-476 三检）；
  新增全 detector 链 CLI 对等回归（nat_framework_escape_test.go）——曾发现最小
  detector 链 helper 与 CLI 全链行为不一致的中间态；c-vuln-benchmark A/B 与基线
  完全一致（PASS 159/226、FP 2/113、FN 62，零回归）。
- **预期效果**：NAT 扫描的 239 条 asprintf 相关误报消除，有效确认数从 271 降回
  真实的 32 条（divide-by-zero 18 + null-deref 7 + unchecked-return 4 + uninit 1
  + dangerous-function 1 + memory-leak 1）。

### 候选重发前自检修复（kimi k3 方案与本轮修复的交叉复核）

发布前对 0.9.9 候选内容做整体自检（版本/扩展一致性、守卫测试、全量 14 包 +
nosqlite 3 包、benchmark A/B、NAT 端到端），并对 kimi k3 最近方案
（a46df706 ternary/branch-hint 守卫、c46ecb57 编排去重/模式复用）与本轮 26
commits 的交叉影响逐点复核，发现并修正三处：

- **vendor 分支提示宏漏识（会致误报）**：本轮 NE-08 将 `UnwrapBranchHint` 收窄为
  精确集（likely/unlikely/__builtin_expect），静默丢失了 kimi k3 a46df706 引入的
  `*_likely`/`*_unlikely` vendor 拼写支持——企业全大写宏（`VOS_LIKELY` /
  `HRP_UNLIKELY` / `OS_LIKELY`）不再被剥离，guard 失效、被保护的解引用会误报。
  恢复 vendor 通道但**要求全大写后缀**：企业惯例命中，而小写用户检查函数
  （`check_likely`）不被误剥（误剥会制造幻影 guard —— 正是 NE-08 要修的方向）；
  小写 vendor 拼写保持 fail-open。
- **field_read / deref_read 源 tier 误归（会误导 AI 研判）**：ND-02（`p = p->next`）
  与 NP-04（`r = *(T **)msg`）新增的两个 origin 在 tier 判定链中无分支，落到
  `external-unknown`——其 verdict fact 声称"唯一的 NULL 源是未证明的外部调用"，
  而实际源是自引用字段读取 / 解引用读取，AI 会被指引去找不存在的调用。
  `hasOpaqueSource` 纳入这两个 origin（同为"扫描树看不见的开放世界值"）→
  opaque-origin tier，并放宽 opaque-origin 的措辞覆盖之。
- **编排示例与批次规则不一致（会诱导过度拆分）**：kimi k3 c46ecb57 的 re-review
  owner 示例用 `null-deref #1–50`，而上方两行的批次规则设的是 100 候选 CONTEXT
  ceiling（194 → 2 × 97）——50 的例子与规则矛盾、重新暗示了刚被成本规则移除的
  过度拆分。改为 `#1–100`。

验证：全量 14 包 + nosqlite 3 包绿；benchmark A/B 与基线完全一致（PASS 159/226、
FP 2/113、FN 62）；NAT 端到端复测与修复前逐条一致（模式 A/B/C 零候选、7 条对照
auto-confirmed）。自检另记录两处不构成发布问题的观察：`MEMORY_RELEASE` 的
`free_api` 在无 release 调用时默认取 alloc API（只写不读的字段，无当前消费者）；
候选人选日期沿用首次 prepare 日（候选迭代惯例）。

## [0.9.8] - 2026-10-21

### 两项"待拍板"的结论（已按方案落地，不再等决策）

**1) auto-confirmed 复核：不做抽样，做"策略类批量确认"。** `unreviewed=0` 是
"AI 阶段完成"的硬门禁，抽样会让它变成可跳过项——用 18 条一次性 `--review-json`
的写入成本，换一个会被悄悄放宽的诚实性契约，不值得。真正该省的是"对纯名单类
发现逐条读上下文"：`dangerous-function`（禁用 API）/`signal-handler`（异步不安全
API）/`weak_algorithm`/`weak_random` 的证明就是"名字在名单里"，复核写成一次批量
`confirmed` + `reason: policy:<list>`，零读源、零 Evidence 打开；语义类
（`null@*`/leak/uninit/oob）保持逐条复核。

**2) null-deref 系统性误报：不做"非空约定推断"，做"扫描范围 + 组裁决"。** 跨函数
字段写入推断对**外部构造**的对象不成立（边界扫描里调用方在树外，字段值恰恰未知），
用它压候选等于用误报换漏报。真正可闭环的是两条：
- **扫描范围**：新增 `scan_scope` 诊断，且 boundary 模式写进扫描摘要——"目标是无
  `main` 的子树，边界指针参数一律 fail-open，请扫 worktree 根"。maf 的 201 条
  null-deref 最可能就是这一类（扫 `maf/src` 而 `main` 在别处）。
- **组裁决**：同函数行在 `_index.md` 里连续（按 file:line 排序），一次判一个契约，
  其余行复用 `group:<fn>:<tier>`；boundary 扫描额外给"树外调用方"快捷判据。
  候选条数不变（每个 still 一条审计记录），但研判从"逐行重推契约"变成"每函数一次"。

### out-of-bounds 边界扫描漏报：声明事实普查扩展到 worktree 头文件

子树扫描（`secguard scan maf/src`）时，结构体与容量宏声明在目标目录**之外**的头文件里
（如 `maf/include`），声明事实普查（`repofacts.Build`）只走扫描目标树、取不到
`svr[MAF_RBL_COUNT]` 的容量，unchecked-index 检测器因 `size <= 0` 静默丢弃
`svr[actived_index]`——生产回归 `maf_show_dataplane_config_active_rbl_server` 漏报。
普查现在额外解析索引文件所在 git worktree 内、尚未索引的 `.h` 文件（跳过 `.git`/
vendored/test 目录，同名冲突仍按"取不到即丢弃"处理），子树扫描也能取到结构体布局与
容量宏。

### 扫描流程闭环：读源/证据预算、子代理红线、组裁决、扫描边界诊断

按 maf 生产扫描复盘（122 文件 / 977 函数，种子 5250 → 候选 314，AI 研判 520s）逐条核对：

- **`--complete-type` 协议矛盾（真 bug）**：step 4 的 Claude Code 分支原文让子代理写完
  findings 后调 `--complete-type`，而 OpenCode 分支与"子代理禁止"规则说不要——子代理
  照做了。已删除该指令，并在子代理提示词顶部加红线（禁止 `--complete-type`/`--audit`、
  禁止重跑 scan/plan/index）。`MarkAIStageDone` 是幂等 UPDATE（同值并发不会写坏行），
  真正的风险是"提前置 done"让 orchestrator 跳过未写完的类型。
- **Evidence 打开预算**：此前只有 ≤5 源读取预算，Evidence 打开无上限（memory-leak 25/25
  全开）。新增 `MAX_EVIDENCE_OPENS_PER_TYPE=12`：决定性 Hint 必须零打开结案
  （`null@cfg-proof`/`null@malloc-fail`/`leak@definite`+`escape@none`/常量 `idx@` 越
  `cap@`/`contract@known`/`async-unsafe@`/`cast@`），只有启发式 token 才开；超预算时
  未决候选进结构化报告 `needs_context`，orchestrator 按候选范围二次下发一次。F6 审计
  增加 `evidence_opens > 12` 观察项。
- **leak 类型 Hint 可裁决**：memory-leak 技能补明确表（`leak@definite`+`escape@none`
  直接 confirm；`leak@conditional` 对比 `free@N,M`；只有 `escape@return|store` 才开
  Code Context）。
- **组裁决**：null-deref / uninit / leak 中同 `Function` + 同来源 token + `guard@none`
  的行按一个契约问题判一次，其余复用 `group:<fn>:<tier>`，不再逐行重推（对应"201 候选
  0 确认"的研判成本）。
- **confirmed=0 跳过写入**：全 dismissed 的分片不写 findings 文件、不调 `--write-json`。
- **分片均衡**：`n = ceil(count/100)` 段、每段 `ceil(count/n)`（201 → 3×67），不再
  100+100+1 或 55/55/55/36。
- **扫描边界诊断（新增 `scan_scope`）**：scan 输出新增 `mode`（`complete-program` /
  `boundary`）+ `enclosing_worktree` + 提示。扫描 `repo/src` 而 `main` 在 `repo/app`
  时，整个模块会被当作外部边界 fail-open——这是 maf 201 条 null-deref 候选最可能的
  量级来源；诊断让它第一次就可见，而不是靠 AI 判 201 次"外部契约"。
- **PATH 写法**：orchestrator 脚本禁止 `VAR=... for ...`，已写进提示词。
- 未改（需产品决策）：auto-confirmed 抽样复核（会破坏 `unreviewed=0` 终态门禁）；
  null-deref 的项目级非空约定建模（需跨函数字段写入分析）。

### 测试夹具的 fd 0 关闭竞态（随机 FAIL 的真因）

`log.New(os.NewFile(0, os.DevNull), ...)` 把 **fd 0** 包成了 `*os.File`：GC 执行该
File 的 finalizer 时会 `close(0)`；此后任何 `open()` 拿到 fd 0，再被下一次 finalize
关闭，就出现随机的 `TempDir RemoveAll cleanup: unlinkat ...: bad file descriptor`。
这就是十轮里"不同用例随机挂、单独跑又过"的根因（与检测逻辑无关），在 `TMPDIR` 放进
仓库或 `/tmp` 时都会出现。四处测试助手改为 `log.New(io.Discard, ...)`；`planner` +
`evidence` 连续 8 轮全量复跑 **0 失败**（此前约 2/6 轮随机失败）。

### 检测器输入统一为全树事实层（声明在头文件不再丢失）

审计发现的系统性缺陷：多处以 `root.FindAll(...)` 只采当前文件的声明事实，声明放在
头文件（`axxx.h -> axxx.c`、`axxx.h + bxxx.h -> cxxx.c` 这种 C 最常规布局）时容量/
类型/宏静默取不到，检测直接消失——out-of-bounds 的 `svr[actived_index]` 只是被撞见的
一个实例。

- 新增共享事实层 `internal/repofacts`：一次遍历全部索引文件，聚合 typedef 别名、对象
  宏、struct/union 布局（成员类型/指针/数组容量+容量符号）、文件作用域数组；按 struct
  tag / typedef 别名精确解析（同名字段互不遮蔽），冲突即判未知（不猜）。
- 接入的消费者：out-of-bounds / buffer-overflow 的成员数组与全局数组容量、容量宏；
  null-deref planner 的数组基址判定（头文件里的数组不再被当成可空指针）。per-file
  扫描仍是快路径，事实层只做兜底。
- 类级回归：`TestDeclarationFactInvariance` —— 同一组 fixture 的内联版与头文件拆分版
  必须产出**完全相同的候选**（out-of-bounds、buffer-overflow），以后任何"只看当前
  文件"的退化都会被它挡住；另加 `TestUncheckedIndexHeaderDeclaredStruct`（原帖形态）与
  `TestArrayCapacityDeclaredInHeader`（头文件全局数组）。
- 体量：benchmark out-of-bounds 2 → 3（新增即 P25）、null-deref 22 不变；redis
  out-of-bounds 1 → 36、buffer-overflow 219 → 230、null-deref 1320 不变。
- 已知未覆盖：`crypto_misuse` 的 undersized-key 仍只扫 `declaration`，结构体成员 key
  在头文件时不报——它需要"非函数实体归属"的事件模型，本轮不改（明确记录）。

本版本经多轮重发收敛为最终内容：正文只列最终能力、验证结果与升级方式（逐轮迭代
明细见 git log 中各提交说明）。

### 发布概要

- **null-deref**：第三方 typedef / 前向声明 / 头文件定义的类型不再因为"类型信息不完整"
  而漏报；外部入口按扫描边界判定是否 fail-open；派生指针的来源归因正确；同一指针的
  多处解引用在一份候选证据里列全。
- **out-of-bounds**：固定数组成员以未校验配置字段为下标的越界读，连同下游空指针以
  "一条 finding + CWE-125→CWE-476 链条"上报。
- **unchecked-return**：按消费点普查收敛"调用处未检查返回值"的系统性误报。
- **CLI**：DB 向上查找在项目根停止，避免把外层 checkout 的旧库当成当前项目。

### null-deref：不完整类型信息

- **断点在播种，不在解析**：tree-sitter 对未知 typedef 完全容错，语法与解引用节点都在。
- **opaque 字段值通道**：base 参数类型在扫描树内不可见时，`p = (T *)base->field` 与
  链式中间值 `base->f1->f2` 播种 fail-open 来源（suspected，永不 auto-confirm）。
- **类型普查**：`collectDefinedTypes` 覆盖无函数的头文件（此前被跳过，导致树内 header
  类型被误判 opaque）；`typedef struct X X_t;` 前向声明仍判不可见。
- **入口边界策略**（取代旧"布局可见 = 非空"判据）：扫描树内有 `main` 时按项目自身非空
  不变式收敛；无 `main`（库 / 部分子树）时边界即外部 ABI，一律 fail-open。两个基准语料
  均为完整程序，候选量零变化。
- **派生指针来源**：`q = (T *)param`、`q = t`（opaque 字段读）、`q = malloc 别名` 的
  tier 归到真正持有来源的变量（caller-arg / opaque-origin / malloc-fail），不再一律
  external-unknown。
- **多解引用点**：按变量收敛仍是一条候选，但 `deref_lines` 与证据 sink 段列出全部解引用
  行（分支内与分支后的 `tree[0].group_name` 都在）。
- **地址取用普查**：注册表裸函数名（`{"get", getCommand}`）与被 `#include` 的生成注册
  片段（`commands.def`）都计入；`ADDR_TAKEN` 因此补齐，注册回调不再被当作死代码或
  不可达而丢弃。

### null-deref：误报与候选量级

- **调用链开放性 fixpoint**：只在"可能为空的值真能到达参数"时播种；纯转发不播种、任一
  环节的守卫闭合整条链。修复生产环境候选从历史 ≤160 爆炸到 1264 的问题。
- **守卫契约**：短路求值、条件非空 getter、guard-mutex 调用三类误报收敛（6 项 FP）。
- **retNullable 三态**：proven（体内有 NULL 路径）/ assumed（fail-open）/ 不可为空，
  分别对应 confirmed / suspected / dismiss。

### out-of-bounds：未校验外部索引

- 新增 `array_oob_read_unchecked` / `array_oob_write_unchecked`（suspected）：结构体
  固定数组 + 字段来源下标 + 函数内无与容量相等的边界检查。
- **头文件拆分形态**：成员数组容量改为全树普查（宏跨文件合并、按 struct tag / typedef
  别名精确解析），结构体定义在头文件时不再漏报——生产回归即 `svr[actived_index]`
  全仓库 0 候选；`&arr[idx]` 传址逃逸优先作为 `oob-escape@`。
- 链条以 `cwe-chain@CWE-125→CWE-476` token、候选 `## Vulnerability Chain` 段、SARIF
  `properties.cwe_chain` 导出；根因与后果只出一条 finding。
- 回归：benchmark Phase 24/25（含头文件拆分正例与修复对照）+ evidence 同形态用例；
  体量 redis out-of-bounds 1 → 30、benchmark 2 → 3，其它类型不变。

### unchecked-return

- 消费点普查：调用结果被使用却未检查、且没有其他消费点做过检查时才上报，修复 IDM 报告
  25/25 全误报的根因。

### CLI / 扩展

- `resolveExistingDBPath` 在第一个含 `.git` 的祖先停止（项目根自己的 DB 仍然命中）。
- `claude-cac`（CodeAgentCLI）宿主下子代理按命名空间名分发。

### 验证

- `go test ./...`：16 个包全绿；`-tags nosqlite` 子集通过。
- benchmark `--selftest`：206 用例、25 个 CWE 标签全映射。
- 本版新增 evidence / planner 回归覆盖不完整类型、入口边界、派生来源、多解引用点、
  注册表与 include 片段；均验证"去掉修复即失败"。
- 体量：redis 7.2.4（136k LOC）null-deref 候选 1283 → 1320（+2.9%，新增为注册回调的
  框架出参，suspected 交 AI）；benchmark 22 条不变。
- 性能：95k LOC / 100 文件合成语料 detectors 85.0s → 87.4s（+2.8%）。

### 升级

- 重装二进制与扩展（`./deploy.sh` 或对应平台安装包），确认 `secguard --version` 为
  `0.9.8`。

## [0.9.7] - 2026-10-16（二次重发）

### 发布后修复（审计 P3 收尾）

- 候选阶段 `report.md` 的 "Candidates by Skill" 表新增 `Auto-confirmed` 列，逐类型拆分机器确认数——此前纯 auto-confirmed 类型（如 out-of-bounds）在表中显示 0 候选，掩盖了实际已确认的发现。
- 移除 injection 检测器命令注入事件中无人读取的死字段 `source`。
- dangerous-function：`pthread_exit`/`ExitThread` 从「非入口函数才触发」改为**无条件禁用**——线程应 `return` 其启动例程（正常退栈 + 返回值交给 joiner），而非调用线程退出 API；`exit`/`ExitProcess` 保留 main 豁免（进程在 main 里退出是预期控制流）。回归用例 `TestDangerousFunction_CategoriesAndMainContext` 增加 `pthread_exit` 在 main 内也必须被标记的断言。

## [0.9.6] - 2026-10-16

### 证据契约断链修复（round2，R2-01~17 闭环）

本轮修复检测器已算出的语义事实在「候选装载 → Evidence 渲染 → Hint → 候选文件/索引」链路上被丢弃的问题，使 AI Agent 能从 `_index.md` 的 `Source`+`Hint` 列直接研判，而不是打开源码或凭空推断。

- **补齐字段流**：TOCTOU 的 `check_function`/`use_function`/`path_arg`、`toctou_shared_state` 的 `mutex`/锁行、crypto `reason`/`key_size`、`format_arg`、path-traversal `path`、memory/resource-leak 的 acquire `api`、integer-overflow `lhs_influenced` 等此前静默归零的字段，现经 `eventProps` 统一解码（数字字符串兼容）后真正进入 `Candidate`。
- **补齐空 Hint 列**：unchecked-return 的 `contract@known/unknown` + `callee@<file>:<line>` 定义定位、divide-by-zero 的 `divisor@<shape>`、deadlock 的 `locks@A|B` + `reverse@<fn>`、use-after-free/double-free 的 `free@N`/`free@N,M`、uninit 的 `certain/maybe-uninit` 等，任何类型的 Hint 不再出现裸 "—"。
- **Code Context 策略**：integer-overflow 改按整函数 span 渲染（上限 200 行，签名→候选）；源→汇锚行落在 ±8 窗口外时按 `[min-3, max+3]` 拓宽；taint 类候选填充 `SourceLine` 并新增 `## Taint Source` 段。
- **unchecked-return**：候选文件新增 `## Failure Contract` 段——`contract@unknown` 时给出 callee 定义定位（跨文件工厂常见），无定义时显式标注"external/library"，AI 不再烧 read 预算盲找。
- **hardcoded-secret**：结构化 `secret_value` 片段脱敏（前缀 4 字符 + 长度），避免报告文件泄露完整字面量。
- **deadlock**：反向持锁函数回填，`reverse_order` 片段与 `reverse@` Hint 在生产链路首次可用。

### 契约守卫测试

- `TestSkillFragmentsMatchBuildEvidence`：SKILL.md 的 Evidence Pattern 与 `BuildEvidence` 片段词汇双向一致性机器守卫。
- `TestSeedPropsFlowToCandidate`：props→Candidate 字段流守卫（覆盖 R2-01~07 的断链）。
- `buildhint_test` / `evidence_package_test` / `zz_range_filter_test` / `zz_lock_order_test` / `zz_unchecked_return_callee_test`：Hint 非空、DivisorInterval 传递、reverse 回填、callee 定位等定向回归。

## [0.9.5] - 2026-10-14（2026-10-15 二次重发）

### unchecked-return 全局变量存工厂函数误报修复（二次重发）

修复 0.9.5 生产冒烟发现的 unchecked-return 误报：`g_user_grp_id_mgr = idm_new_idmgr(&cfg)`
这类「`_new` 工厂函数返回值存入全局变量」被误判为 CWE-252。根因有二：

1. `apikb.IsAllocator` 的 `_new` 子串启发式把 `idm_new_idmgr` 这类对象工厂当成了分配器，
   契约仅按名字猜测（`contract@unknown`）；
2. 检测器的「返回值是否被检查」分析（`checkedVars`）是**函数作用域**的，而全局变量的
   判空发生在别的函数的 use 处（或懒初始化守卫），检测器看不到，于是把「存入全局」误判为
   「未检查」。

修复：`unchecked_return.go` 对 `contract@unknown`（名字启发式）的分配器调用，当返回值存入
**非局部存储**（全局/static/extern，判定为「既非本函数局部声明、也非参数」）时不再产事件。
真正缺陷（解引用 NULL 全局）由 null-deref 在 use 处兜底；声明式分配器（malloc/strdup/VOS_*）
存全局、启发式工厂存局部，均仍照旧报告。

回归用例：`tc_unchecked_return_global_assign.c`（单文件）+ `unchecked_return_crossfile/`
（跨文件复现 `idm_db_id.c` 引用 `idm_idmgr.h` 声明、`idm_idmgr.c` 实现的真实场景）+
`unchecked_return_global_assign_test.go`（全局存工厂 0 事件 / 局部存工厂仍 lead / malloc 存全局仍报）。

### null-deref 字段强转派生指针漏检修复（重发）

修复 0.9.5 生产验证发现的系统性漏检（false negative）：`tree = (T*)(resp->group_data);
tree[0]` 这类「字段读取 + 强转 → 局部指针」的空指针解引用未被 null-deref 检出。根因是
字段/下标读取赋值 `q = p->f` 只传播字段位置 `p->f` 自身的空值源、不传播基指针 `p` 的
空值源，导致派生指针 `tree` 无法继承参数 `resp` 的 caller-null 源，在 `nullable_source`
过滤环节被淘汰。

- `null_flow.go`：字段/下标读取复制新增 `copyFieldBase` 效应——`q = p->f` / `q = (T*)p->f`
  同时把基指针的空值源传导给 `q`（字段位置自身空值之外），派生指针得以继承 caller-null 源；
- 仅作用于 null-deref（`nonNullKills` 门控），taint / use-after-free / uninit 流不变；
- 派生指针仍为 `suspected`、不 machine-confirm，判空守卫（`if (tree == NULL) return;`）正确抑制；
- 回归用例 `zz_null_deref_field_cast_test.go`：未判空调用方 / 字面 NULL 调用方 / 不透明结构体 / 判空抑制。

### implicit-contract 隐式契约缺失检测（CWE-20，新增 vuln type）

新增 `implicit-contract` 能力：检测「函数入口缺少对输入对象关联状态校验」的隐式契约
缺失——结构体指针参数的可空指针字段（如 `tree = (T*)resp->group_data`）在无支配性判空的
情况下被解引用。区别于 null-deref 的「可证明空源」，本类型覆盖**开放世界**场景（字段由
调用方/框架供给、函数自身不写该字段），全部 `suspected` 交 AI 研判，绝不 machine-confirm。

- **证据门（三选一，无证据不产候选）**：
  - E-b 自证：函数自身在另一条路径判过该字段空；
  - E-a 同类契约：同形参类型的兄弟函数判过该字段空（按声明类型锚定，不跨 struct 裸名匹配）；
  - E-c 调用方：调用方判空作证据；**所有**调用方都判空则抑制（调用方已完成校验，§7.1）。
- **确定性砍刀**：call-reach 不可达丢弃；CFG `ReachesAvoiding` 守卫支配丢弃（逐 use site）；
  字段被函数自身写则归 null-deref（避免双告警）。
- **count/length 只作可选增强证据**，不 gate 检测——`tree == NULL`（指针判空）独立于任何
  计数关系；`count==0` 是业务语义，不做独立 `count_guard`。

配套：新增 `CONTRACT_GAP` 事件 + `evidence/contract_gap.go` detector +
`planner/filter_contract_gap.go`（守卫支配 + 调用方校验抑制）+ `implicit-contract` skill；
schema 枚举/`vuln_type_skill.go` 同步。回归用例：`tc_contract_gap.c`（E-b 部分守卫/纯指针
无 count/无人判空反例/调用方校验两侧）、`tc_contract_gap_prod.c`（生产用例
`import_dn_group_tree_refresh` 镜像 + 变体：兄弟契约、单分支判空、count==0 处理但指针未判、
字段读未解引用、调用方已判空）。

### dangerous-function 分层策略扩展（CWE-676）

将 `dangerous-function` 从「10 个无争议函数的极简名单」扩展为**分层的禁用函数策略
检查**，覆盖企业编码规范中「调用即违规」的函数族。检测器仍在
`evidence/dangerous_function.go`，内置规则表按 category 分层：

- `process_exit`：`exit`/`ExitProcess`/`pthread_exit`/`ExitThread`（仅**非入口函数**）、
  `atexit`、`abort`
- `stack_allocation`：`alloca`
- `nonlocal_jump`：`setjmp`/`longjmp`
- `unsafe_memory`/`unsafe_string`/`unsafe_format`/`unsafe_scan`：非 `_s` 的
  `mem*`/`str*`/`wcs*`/格式化输出/格式化输入/`gets` 族
- `unchecked_conversion`：`atoi`/`atol`/`atoll`/`atof`
- `unsafe_alloc`：`realloc`
- `assert_usage`：`assert`
- `insecure_temp`/`obsolete_api`：原有清单（`mktemp`/`gethostbyname`/`inet_addr` …）

判定：除 `assert_usage` 外全部 **confirmed**（名字匹配即缺陷）；`assert` 是否用于
校验入参需意图判断，交 AI 研判（**suspected**）。`exit` 族仅在
main/wmain/WinMain/wWinMain 之外报；`inet_addr(常量)` 仍豁免。

`unsafe_memory`/`unsafe_string`/`unsafe_format`/`unsafe_scan` 与
`buffer-overflow`/`injection`/`format-string` **刻意重叠**：后者回答「这一次调用会不会
溢出/注入」，前者回答策略维度「是否使用了非 `_s` API」。

配套：`registry.go` 增加 `CategoryConfidence{assert_usage: suspected}`；
`SKILL.md`/`vuln_type_skill.go`/`docs/config.md`/`usage.go` 同步；`tc109` 与 benchmark
`p11_dangerous_function.c`（DGF-01..15）扩展；`AI_JUDGMENT_BOUNDARY.md` 登记
`assert_usage` 例外。

### Annex K `_s` 合约表修正：`snprintf_s`/`vsnprintf_s` CountArgIdx

`SecureFunctions` 中 `snprintf_s` 和 `vsnprintf_s` 的 `CountArgIdx` 误设为 `2`，
指向 format 字符串参数而非 count 参数。C11 Annex K 的签名为
`snprintf_s(s, n, format, ...)` / `vsnprintf_s(s, n, format, ap)`——`n` 既是容量
也是最大写入数，无独立 count 参数。修正为 `CountArgIdx: -1`。原值因
`evaluateSizeArg` 对字符串字面量返回 0 而未造成误报，但合约定义错误已修正。
`tc68` 增加 `secure_lying_snprintf` / `secure_correct_snprintf` 回归用例。

### IDM 仓库误报治理：分级修正（第二轮）

对 `docs/实战IDM仓库误报问题改进建议.md` 第一轮未闭环的项逐条复现后判定：**「机器自动
确认」的误报必须修**（AI 没有机会过滤），**启发式命中不得进确定性层**，**漏报优先于
误报**。本轮落地 4 项：

- **dangerous-function / `inet_addr`（CWE-676）**：规则表自己写着它的风险是「运行期可控
  字符串 + 未检查 `INADDR_NONE`」的**条件**风险，却按「调用即缺陷」自动确认，与规则自身
  的理由矛盾。inet_addr 改用类别 `obsolete_api_conditional`（→ `suspected`），交 AI 按
  实参来源与返回值检查研判；`gethostbyname`/`gethostbyaddr`/`mktemp` 等**无条件**风险项
  仍是 `confirmed`，`inet_addr(<常量>)` 仍豁免。`SKILL.md` 补了对应研判规则（内部配置
  字段/已解析协议值/已查 `INADDR_NONE` → dismiss）；`AI_JUDGMENT_BOUNDARY.md` 同步登记。
- **injection：纯透传执行器不再自动确认**。`idm_exec_sql(sql) { return sqlite3_exec(g_db,
  sql, ...); }` 体内**没有任何 SQL 构造**，字符串完全来自调用方，「调用方拼的 SQL 是否可
  注入」在本地无法判定；这类候选改为 `suspected` 交 AI（原先的 drop 分支只在「看不到调用
  方污染」时生效，一旦 PARAM_BINDING 证明有污染就升级 confirmed，正是误报来源）。函数内
  `sprintf` 构造后 exec 的真实注入**仍为 confirmed**（回归用例覆盖两侧）。
- **unchecked-return：名字启发式命中不再自动确认**。新增事件属性
  `contract_known`：被调方是内置 API 表 / 已声明 allocator / **函数体已检视**的透传
  wrapper 时为 true；仅凭名字像分配器（`alloc` 子串 / `_dup` / `_new`）+ 返回指针的匹配
  为 false，`ReturnCheckFilter` 只提升 true 的候选。这与 hardcoded-secret 的
  `value_proven`（值本身确定 vs 仅名字命中）同构。修掉文档 mode A 的 3 个误报
  （`idm_asset_record_dup` 往调用方缓冲区拷贝、不会失败），而 `malloc(n)` 未判空这类
  **契约已知**的漏判仍为 `confirmed`。
- **use-after-free 漏报修复（非文档项，本轮复现发现）**：`free(p); p->n = 1;` 这类
  **对被释放对象整体做字段写**此前被漏报——`isFieldWrite` 把所有字段写都排除在「使用」
  之外，但该排除只对「被释放的是那个字段」成立。现在字段写会记一条**基对象**使用，
  匹配阶段再按 `fs.field` 丢弃：`free(s->msg); s->msg = NULL;`（字段释放后清指针）与
  `free(s->msg); return s->mode;` 仍不报，`free(p); p->n = 1;` 现在报（写已释放内存 =
  堆破坏）。实测 `p->n=1`/`p->next=0`/`*p=`/`p[0]=`/读/传参 7 种形态全部命中。

另外两项判定为**无需修改**（复现为「不产生候选」或已修）：
- **double-free / use-after-free 的文档形态不成立**：`http_destroy_active_conn_list(pool)`
  / `http_destroy_idle_conn_list(pool)` / `http_free(pool)` 与 `free(p); free(p);` 的复现
  用例中，前者 `seed_count=0`（`_destroy` 名字启发式已不再等同「释放该对象」），后者只对
  真 `free` 命中，与文档描述的误报不符——已在更早版本修掉。
- **null-deref 的「被调函数入口守卫」已被识别**：复现中 `callee_guarded(p){ if(p==NULL)
  return -1; return p->v; }` + caller 传未证非空变量 → **0 候选**，而未加守卫的对照函数
  → 1 个 `suspected`。文档 risk #2 的 resize 语义在 v0.9.4 已修。

同时把字符串常量表收敛为一份：`buildGlobalStringMacros` 扩展为支持宏拼接
（`#define LOG DIR "/log"`）并被 path-traversal 复用（原先 path-traversal 自带一份
per-file 宏表，属重复），path-traversal 只额外收集本文件的 `static const char` 对象。

回归用例：`zz_quality_round_test.go`（UAF 字段写/字段释放对照、`contract_known` 两侧、
inet_addr 三态：常量豁免 / 参数与字段 suspected / 其他 obsolete_api 仍 confirmed）、
`TestReturnCheckFilter_HeuristicAllocatorStaysSuspected`、
`TestTaintSourceFilter_PassthroughSQLNotAutoConfirmed`。未发布版本，`VERSION` 不变。

### IDM 仓库误报治理：常量路径与安全函数族（第一轮）

针对 `docs/实战IDM仓库误报问题改进建议.md` 中 30 个误报的根因，检测器/收敛层收敛：

- **path-traversal（CWE-22）**：
  - **编译期常量路径识别（零配置）**：`buildStringConstants` 收集文件内的字符串常量
    ——展开后只由字符串字面量/已知常量构成的宏（`#define DIR "/var"`、
    `#define DB DIR "/db"`）、以及 `static const char` 且未被重新赋值的对象
    （数组形式 / 指针形式；指针形式要求 `static` 且在文件内无赋值）。sink 的路径实参
    直接是这些名字时抑制候选；实参是**仅由常量拼装**的本地缓冲区时同样抑制
    （`snprintf(path, sizeof path, "%s", DB_PATH)`、`strcpy(path, DB_PATH)`，按
    dest-arg + 全常量实参列表判定）。反例全部保持上报：`#define P DIR user_name`
    这类混入未知标识符的宏、非 const 的 `static char[]`、被重新赋值的
    `static const char *`、非 static 的 `const char *`，以及
    `snprintf(path, sizeof path, "%s/%s", BASE, name)` 这类含运行期分量的构造
    （常量 BASE 本身不构成安全证明：`name` 里的 `../` 仍能逃出 BASE，故交 AI 研判）。
  - **AI 研判边界收紧**：`TaintSourceFilter` 不再因「外部可达的参数流到 sink」把
    path-traversal 升级 `confirmed`，改为保持 `suspected` 交 AI。「外部数据到达路径
    参数」只证明调用方能影响字符串，不证明能出现目录逃逸分量——按
    `AI_JUDGMENT_BOUNDARY.md` 的定义，confirmed 要求缺陷在每条路径上成立。
    injection/format-string 的升级保持不变（未参数化的 sink 被外部数据触达即为缺陷）。
    `AI_JUDGMENT_BOUNDARY.md` 已把 path-traversal 从 confirmed 表移入「故意留在
    suspected」表。这正是文档 P0 建议「auto-confirm 分级」的落地，一次性消除该类
    9/9 的自动确认误报。
  - 未采用 `[guards.path_traversal]` 配置：名称白名单只能表达「函数 F 校验值 V」，
    覆盖不到「路径由谁拼出来」这一数据流事实（IDM 9 个误报里仅 2~3 个属于该形态），
    却引入一个需要用户维护、配错就静默漏报的配置面，因此改为零配置的常量识别 +
    交 AI 研判。
- **integer-overflow（CWE-190）**：无符号减法流入 Annex K / Windows `_s` 安全函数族
  （`sprintf_s`/`memcpy_s`/`strcpy_s` 等，`apikb.SecureFunctions`）的参数时不再报
  `unsigned_sub_underflow`——这些函数在运行期校验容量/长度并以错误码返回，不会越界。
  抑制范围**仅限** `_s` 族：`apikb.SafeFunctions` 还包含 `strlcpy`/`strlcat`、
  `sqlite3_bind_blob`、`openat`、`exec*` 等「长度参数被无校验消费」的 API，其下溢仍是
  真实缺陷，必须继续上报。
- **unchecked-return（CWE-252）**：
  - 函数指针遮蔽系统调用名：函数内以 `read`/`write` 等名字声明了**先于调用点**的局部
    对象（如 `int (*read)(void *, size_t, void *);`）时，该调用不是 POSIX 系统调用，
    不再上报。
  - 间接防护改为**基于被调函数入口守卫**：`v` 作为实参传给一个在入口处拒绝该参数并
    返回失败码的被调函数（`if (p == NULL) return -1;`），且调用结果被检查（内联判断，
    或存入随后被检查的变量），则 `v` 的 unchecked-return 事件是误报。判定要求：
    守卫分支必须返回**失败**哨兵（`return 0;` / 裸 `return;` 不算）、极性正确
    （`if (p != NULL) ... else return -1;` 算，`if (p != NULL) return 0;` 不算）。
    仅凭「变量出现在条件里的某个调用实参中」不再抑制——`if (strlen(p) > 0)` 是对
    可能为 NULL 的指针解引用，仍然上报。
- **配置文档同步**：`secguard config --help`/`--example` 与 `docs/config.md` 补齐 5 个
  此前只存在于代码里的配置段（`allocators`/`deallocators`/`ownership_transfer_calls`/
  `nullability`/`integer_overflow`）。`docs/config.md` 是本仓库约定与
  `SKILL.md`/`vuln_type_skill.go`/`usage.go` 一起同步的配置面文档，此前一直缺失。

回归用例：`path_traversal_constant_test.go`（7 个常量形态抑制 + 6 个可影响形态上报）、
`tc_unchecked_return_indirect_guard.c`（含极性/成功返回/解引用三类反例）、
`integer_overflow_safe_sink_test.go`（`sprintf_s` 抑制 + `malloc`/`strlcpy`/
`sqlite3_bind_blob` 仍报）、`filter_taint_source_test.go`
`TestTaintSourceFilter_PathTraversalNotAutoConfirmed`（path-traversal 保持 suspected、
injection 仍为 confirmed）。未发布版本，`VERSION` 不变。


## [0.9.4] - 2026-10-12

### null-deref「检查后扩容再取址」误报收敛（CWE-476）

厂商反馈 `*data` 误报：

```c
data = (user_binds_t *)shm_deque_at_safe(&g_user_bind_tbl.deq, uid);
if (data == NULL) {
    if (shm_deque_resize(&g_user_bind_tbl.deq, uid + 1) != 0) return -1;
    data = (user_binds_t *)shm_deque_at(&g_user_bind_tbl.deq, uid);
    *data = (user_binds_t){0};   // 误报
}
```

`shm_deque_at` 是未知外部函数，其返回值按 fail-open 记为 `external_call` 可能为空来源，故 `*data` 被列为 suspected 交 AI 研判。

根因：这是标准的「先检查扩容、再按下标取址」惯用法——容器已成功扩容到 `uid + 1`，取下标 `uid` 必然在界内，访问器返回有效内部指针，不可能为 NULL。

修正（`planner/null_contract.go` 新增 `growThenAccess`，由 `filter_nullable_source.go` 收敛）：
- 变量最后一次赋值是指向未知外部访问器的调用（非 allocator、非已知可能为空 libc），且其唯一空来源为 `external_call`；
- 该赋值之前存在一个**受失败保护**（`if (g(...) != 0) return;`）的扩容调用 `g(container, size)`，与取址调用**同一容器表达式**，且 `size` 与下标为**同基表达式且常量偏移更大**（`resize(d, uid+1)` + `at(d, uid)`，或 `resize(d, n)` + `at(d, n-1)`）；
- 扩容调用名可识别（resize/grow/ensure/reserve/expand/extend）。

边界（反例用例保证不引入漏报）：取址发生在扩容之前、调用非扩容函数、下标不小于 size、allocator 结果、不同容器、size 与下标无同基关系、扩容未做失败检查——以上均仍作为候选上报。

测试：新增 `TestNullDeref_CheckedGrowThenAccess`（4 正例收敛 + 7 反例仍上报）；`go build` / `go test ./...` / nosqlite 子集 / `go vet` 全绿。

### 重新发布（2026-10-14，厂商演示反馈）：0 候选类型的 auto-confirmed 复核盲区

厂商对 `/usr1/code/support/idm/src` 全量扫描发现 41 条流水线 auto-confirmed 发现（5 个类型：crypto-misuse、double-free、injection、unchecked-return、use-after-free）因 `candidates_by_type == 0` 未进入 Scale gate 分发，跳过 AI 二次复核直接计入最终报告。

根因：`secguard scan` 输出只给全局 `auto_confirmed_count`，没有 per-type 分项；工作流 Scale gate 仅按 `candidates_by_type > 0` 派发子代理，0 候选但有 auto-confirmed 的类型（收敛阶段被全部机器确认）无人复核，`--list-auto-confirmed` 在审计时仍返回 41 条未复核项。

修正：
- `secguard scan` / `diff` 输出新增 `auto_confirmed_by_type`（每类型机器确认数），orchestrator 在分发阶段即可识别 0 候选但需复核的类型。
- OpenCode / opencode-nga 的 `secguard_scan` MCP wrapper 同步转发 `auto_confirmed_by_type`（此前只透传精选字段，会丢掉该字段使 OpenCode 平台编排仍失明），并在控制台摘要打印 Auto-confirmed by Type 表。
- `secguard status --per-type` 新增 `auto_confirmed` / `unreviewed_auto_confirmed` 每类型字段，兜底时无需逐类型 `--list-auto-confirmed` 即可定位未复核项。
- Scale gate 的 `type_count` 改为 `candidates_by_type > 0 OR auto_confirmed_by_type > 0`，0 候选类型按「re-review-only」模式派发子代理。
- 子代理 prompt（`agent-body.md` / `command-instructions.md`）新增 0 候选复核模式：跳过 `_index.md`，直接 `--list-auto-confirmed --type <type>` + `--review-json`。
- finalize 阶段兜底：`--list-auto-confirmed` 非 0 时按类型补发复核子代理，而非仅在观察项表提示。
- 注：`--list-auto-confirmed --type` 过滤本已存在（建议 5 无需改动）；SARIF 已标注 `review_status`/`review_reasoning`（建议 6 已部分覆盖，unreviewed 因 finalize 阻断不再进入最终报告）。

测试：`go build ./...`、`go test ./...` 全绿；新增 `TestListPerTypeStatus_AutoConfirmedCounts`（0 候选类型 auto_confirmed/unreviewed 计数），scan 输出契约测试新增 `auto_confirmed_by_type` / `seeds_by_type` 键断言。

### null-deref void* 契约收敛漏报修正（ND-3 / RISK-2，CWE-476）

v0.9.4 首次发布的 ND-3 修复（commit `d8410b4`）引入 `contractDerived` dismiss 规则收敛 void* 契约解引用误报，但端到端验证发现一条漏报路径：当 accessor 调用（`t = (T*)get_raw(p); t->f`）的 `get_raw` 是可能返回 NULL 的普通函数时，`contractDerived` 仍追溯赋值 RHS 到 void* 契约参数并 dismiss，导致真缺陷被抑制。

根因：`contractDerived` 对 `call_expression` RHS 统一假设「函数名不在 allocator / known-nullable 列表 → 返回值非空 → 追溯参数到契约」，无法区分「框架保证非空的 accessor」与「可能返回 NULL 的普通函数」。

修正：`contractDerived` / `derivedName` / `derivedExpr` 新增 `models *nullModel` 参数；遇到 accessor call 时调用新增的 `nullModel.hasExternalCallSource` 检查赋值目标变量是否存在 `external_call` null source。若存在（分析器认为 accessor 可能返回 NULL）则不追溯、不 dismiss，surface as suspected 交 AI 研判；直接 cast 无 external_call source 则仍追溯，正确收敛。

端到端验证（本地 CLI + C 夹具）：FP-1 direct cast / FP-3 type-agnostic alias 仍正确抑制；FP-2 accessor cast 改为 surface as suspected（交 AI）；TP-1/2/3 仍正确检出；RISK-2（accessor 返回 NULL）从漏报修正为 candidate (suspected)。benchmark `ND-10` 从 `no_finding` 改为 `finding`，`expected_final_certified` 77 / `expected_no_finding` 65。

### integer-overflow 子代理超时根治（CWE-190，紧急修复）

v0.9.3 生产冒烟（nlog `src/` 全量扫描，1012 文件 / 7092 函数）中 `integer-overflow` 两个子代理均因 LLM 单次推理超时失败（`total_tokens: 0` + `Request timed out`），117 条候选全部未落库判定。根因是 `unsigned_sub_underflow` 候选（98/117）只有 `cat@` 类别标签、无任何数据流事实，子代理被迫逐候选打开 ±8 行源码找 guard 与操作数来源，单 turn 推理量过大导致 API 超时。本次从「收敛阶段用语义图算清事实」彻底闭环：

- **interprocedural bounded-return summary（`evidence/bounded_return.go`）**：给每个被索引函数计算「返回值 ≤ 某 capacity 参数」的截断包装器契约（`snprintf_truncated_s`/`sprintf_s`/`vsprintf_s` 及转发到它们的一跳/多跳自定义包装器），带保守不动点 + 环保护。累加器模式 `length += add_*(buf, size - length)` 因此在检测阶段被证明有界并自动 dismissed，不再进入 AI 研判——这是 98 条 `buf_len - length` 类候选超时的直接原因。
- **配置驱动截断包装器白名单（`apikb.TruncatingWrapperCapArg` + `secguard.toml [integer_overflow.truncating_wrappers]`）**：对定义在扫描树外的第三方截断包装器（如 `nlog_syslog_add_*`），用户可声明 `name = <capacity 实参下标>` 一键闭环，与 memory-leak 的 `[ownership_transfer_calls]` 同款机制。
- **累加器容量实参校验（`boundedAccumulators`）**：只认「`total - length` 剩余空间 / 首次 `total` 全量」的严格形状，两个全量写（`length += f(buf, 100)` ×2）不会被误判有界，杜绝把真溢出当误报漏掉。
- **operand provenance Hint**：`unsigned_sub_underflow` 的 Hint 从裸 `cat@` 升级为 `lhs@<kind> rhs@<kind> rhs-influenced sink@<kind> guard@none`，AI 从 `_index.md` 一行即可判断被减数来源（`rhs@param`/`rhs-influenced` = 外部可控，真实风险；`rhs@local` 无 `rhs-influenced` = 内部有界累加器）。
- **入口 guard 自动消除（`planner/filter_unsigned_sub.go`）**：`if (consumed > total) return;` 早退 guard 证明减法安全，收敛阶段直接 dismissed。
- **Fix Suggestion 按 category 细分**：`unsigned_sub_underflow` / `size_calc_overflow` / `integer_overflow` 各自给出减法 guard、乘法检查、加法检查模板，不再统一塞 malloc 场景。
- 回退上一版「函数级 200 行 Code Context」为 ±8 窗口（保留 `## Location` 一行函数签名）：117 行 `_index.md` ≈ 8K token 本身不构成压力，真正会爆的是 106 个证据文件 × 200 行 ≈ 200K+ token，改为密集 Hint 承担判定，避免源码上下文炸弹。

测试：`TestIntegerOverflow_MixedAccumulatorBoundedReturn`、`TestTruncatingWrapperCapArg_*`、`TestLoad_IntegerOverflowTruncatingWrappers`、`TestUnsignedSubGuard_*`、`TestBuildHint` 等全绿。

### 重新发布（2026-10-12，厂商复测反馈）：累加器真实代码形状补全

厂商用 v0.9.4 复测后反馈：`unsigned_sub_underflow` 的累加器误报（`buf_size - len`）仍有 ~80 条未消减。回源定位到 `boundedAccumulators` 只认「`uint32_t len = 0;`（声明初始化）+ `len += f(...)`」这一种形状，漏掉了真实代码里两种同样常见、同样有界的形状：

- **`len = 0;` 赋值语句初始化**：此前被当成「非累加写」而将 `len` 整体排除（disqualify），实际是安全复位，仍满足 `len <= total` 不变式。
- **`len = f(...)` 纯赋值首写**（`len = snprintf_truncated_s(buf, size, ...)` 后接 `len += f(...)`）：此前同样被排除，实际是「覆写为 callee 的有界返回值」，恒 `len <= total`。

现 `boundedAccumulators` 区分「覆写写（`= f(...)`，恒有界）」与「累加写（`+= f(...)` / `= len + f(...)`，两个全量累加才可能超 total）」，并把 `len = 0` 识别为安全复位（重置增长、保持 total）。回归夹具 `tc129` 增加 `fmt_buf2`（赋值初始化）/`fmt_buf3`（纯赋值首写）两个形状，`TestIntegerOverflow_MixedAccumulatorBoundedReturn` 断言两者均不再发射候选。

### 重新发布（2026-10-13，第二轮生产审视闭环）：跨函数误报消除 + 编排稳定性

对「0.9.4 版本扫描审视改进建议第二轮」逐条回源核实后的闭环修复：三处跨函数误报（其中一处为 high 级 memory-leak 误报）与两处编排稳定性问题，其余条目核实为已修复或误诊、未改代码。

- **injection per-type 统计漏计（真缺陷）**：`status --per-type` 的 `written_count` 只按主 CWE（CWE-78）计数，规则 id 为 `CWE-117` 的日志注入 finding 落库后仍显示 0，导致编排器 F5 误判子代理失败并触发不必要重试。现 `ListPerTypeStatus` 按类型全量 CWE（canonical + legacy + category，新增 `planner.CWEsForType`）求和并统一大小写归一化。测试 `TestListPerTypeStatus_MultiCWE`。
- **divide-by-zero 跨函数三元返回值漏分析（真缺陷，medium 误报）**：`returnSummaryResolver.exprInterval` 缺 `conditional_expression` 分支，`nlog_get_clear_cycle_times()` 返回 `cond ? (2*SECONDS_FOR_8H) : (2*SECONDS_FOR_1MIN)` 被判「未知」而不过滤。现两臂皆非零才判非零（任一臂可能为零则保持保守）。测试 `TestDivideByZeroReview_TernaryReturnCall`。
- **dangerous-function 字符串宏参数未按常量过滤（真缺陷）**：`inet_addr(NLOG_HOST_IP)` 中 `NLOG_HOST_IP` 是字符串型宏，`hasConstantArg` 只认直接字符串字面量与整数宏，导致本应安全（INADDR_NONE 混淆不存在）的调用被标 high。现新增 `buildGlobalStringMacros` 收集字符串型宏。测试 `TestDangerousFunction_StringMacroConstant`。
- **memory-leak 经 helper 的所有权转移漏识别（真缺陷，high 误报）**：`nlog_db_create_new_ctrl_item` 分配后经 `nlog_set_mon_disk_head(p)`（内部 `g_head = p`）注册到全局链表并返回缓存指针，调用方不持有所有权；但借出检测只认直接写全局，且函数名 `_new` 子串被零配置分配器启发式独立命中，被误报为 high 泄漏。现新增精确的跨函数「参数存入全局」摘要（`globalStoreFuncs`/`storesParamToGlobal`）+ borrow 集合（`borrowFuncs`）抑制命名启发式（`isBorrowCall`）。夹具 `tc134` + 测试 `TestMemoryLeak_BorrowViaHelperCall`。
- **编排：批量容量估算改为二维（真缺陷）**：`batch_type_count × 12 < 54` 只按类型数估算，4 类型 × 12 = 48 通过校验但 86 候选 + 4 次 skill 加载实际溢出子代理，遗留 race-condition 未处理。现改为 `type_count × PER_TYPE_FIXED_TURNS(6) + candidate_count × PER_CANDIDATE_TURNS(0.8) ≥ 54` 即拆分（`extension/shared/command-instructions.md`）。
- **编排：遗留类型重派单而非放弃/顺序自分类（真缺陷）**：`written_count == 0`（从未启动）的类型此前被 F1 标记 missing-type 或顺序自分类（墙钟 +3~5 分钟）。现 F1 优先派全新单类型子代理重试一次，禁止顺序自分类，仅二次仍空或子代理不可用才标 missing-type；并加 `terminal_state == "done"` 守卫避免把「全 dismissed」误当「未启动」。

## [0.9.3] - 2026-10-11

### 重新发布（2026-10-12）：生产冒烟复核修复（12 项回源）

对 v0.9.3 生产冒烟报告（xlog 全量扫描，约 1012 文件 / 7092 函数 / 178358 行）的 12 项发现逐项回源复核：8 项含真实缺陷（其中"out-of-bounds 漏报"的漏洞判断为误诊、日志误报为真缺陷）已修复，4 项判定为误诊或能力空缺。

- **uninit_variable 检测器 panic（P0，真缺陷）**：`outputParamInitializedVars`（`evidence/uninit_variable.go`）在调用点无函数摘要（外部库函数）时仍读取 `summary.ParamWrites`。命中"已知 out-param 函数 + 非输出参数取地址"形状（`localtime_r(&t, &tm)`：`&t` 不在 `outputParamInitializerArgs` 的输出下标集合内）即空指针崩溃，整个 uninit 检测器中断，候选被静默截断。根因定位方式：v0.9.3 日志只留一句 `nil pointer dereference`、无行号，本地用一个 C 代码库当复现靶子跑出同样 panic，补打堆栈后定位。现摘要为零值时以零值 `FuncSummary` 兜底；确定性回归夹具 `tc131_uninit_addr_outparam.c` + `TestUninit_AddrOutParamNilSummaryPanic`（修复前该测试必 panic，已验证）。`detector panicked` 日志同时补打完整堆栈（`debug.Stack()`），避免同类崩溃再次不可定位。
- **category filter 告警误报（真缺陷，日志层）**：`category filter dropped all seed events` 打印的是 `spec.Categories`（本类型**允许**清单）而非真实被丢弃的 category，且对"种子事件被兄弟类型认领"这一正常路由也告警。真实会话中 out-of-bounds 丢弃写向 BUFFER_ACCESS 事件（归 buffer-overflow）被误读为"6 个 OOB 读取被类别过滤器一刀切"的漏报。现仅当被丢弃 category **无任何注册类型认领**（真实漂移）才 WARN，并输出真实 `orphan_categories` 计数；正常跨类型路由降为 Debug，明细写入 `PipelineSummary.SeedRoutedByCategory` 供审计。测试 `TestUnroutedCategories`。
- **format-string（真缺陷 ×2）**：① `fprintf_s`/`vfprintf_s` 的格式串实参下标错为 0（`(FILE*, fmt, ...)` 应为 1），导致字面量格式串被当成非常量 sink 误报（实测 `fprintf_s(fp, "%d\n", 1)` 入选候选）。② Annex K `_s` printf 变体位于 `SafeFunctions`，被 `safe_function_exclude` 无条件丢弃——与 format-string 检测器刻意发射 `_s` 非常量格式串（CWE-134）自相矛盾，生产会话 36 个种子 100% 过滤为零。现格式串类别仅允许 curated 项目安全包装函数豁免，边界安全不再豁免格式串。回归 `tc132_format_string_annexk.c`、`TestFormatString_AnnexKFormatIndex`、`TestSafeFunctionFilter_FormatStringUnderscoreSNotDropped`。
- **`--write-json` 定位字段静默丢失（真缺陷）**：缺省或拼错（如 `filepath`/`line_number`）的定位键解码为零值，静默落库为 `file_path=''`/`line=0` 且 exit 0。现拒绝空定位并指明期望键名，同时接受 DB 列名别名 `file_path`/`line_number`/`function_name`（`findingInput.normalizeAliases`）。
- **`--review-json` 契约（真缺陷，轻）**：缺失/拼错必填字段时报 `entry N (finding M): missing required field "review_status" ...`（含期望值与"拼错即为空"的提示），不再只报 `invalid review_status ""`；`report --help` 补齐 `--review-json` / `--list-auto-confirmed` / `--type` / `--limit` 说明与必填字段清单。
- **`report --audit` 复核兜底（真缺陷）**：audit 前不校验 `status=auto-confirmed 且 review_status 为空` 的 finding；0 候选类型不派子代理时，该机器确认项会被静默带过。现审计信封新增 `unreviewed_auto_confirmed` 与 `warning`（`auditNoticeFields`，不改变退出码契约）。
- **scan.log 缺终态（真缺陷，轻）**：日志止于 plan 阶段且随即关闭，扫描结束边界与退出状态均不可审计。现以命名返回值在退出时补记 `scan finished` + `exit_code`（含 `--fail-on` 门禁的 2）。
- **report.md 计数口径（真缺陷，轻）**：per-type 表新增 `Auto-confirmed` 列区分机器确认与 AI 确认；`findings/` 文案更正为 "confirmed（pipeline auto-confirmed + AI）"。

#### 复核后判定为误诊 / 已实现（未改动代码）

- **memory-leak 收敛链漏掉真实泄漏（`xlog_db_delete_all_table:234`）**：误诊。`candidates/` 只承载首轮待 AI 研判的 suspected 线索；`status=auto-confirmed` 的确定性发现按设计直接落 findings 表并进入二次复核。已按报告给出的形状构造最小复现：泄漏被检测器正确发射并 auto-confirm（`xlog_db_create_new_ctrl_item` 分配 + NULL 检查 + 后续早退），无需修改 `leak_proof`/`ownership_transfer`。
- **out-of-bounds 6 个种子被类别过滤器丢弃 = 确定性漏报**：误诊，见上。读写向 category 已分别路由到 out-of-bounds / buffer-overflow，实测两类均正确进入候选/auto-confirm。
- **`.sgre/.tmp/` 残留未清理**：误诊。`secguard scan` 启动即 `RemoveAll` + `MkdirAll`；残留的 `<type>-partN.json` 是 scan 结束后 AI 阶段写入的中间产物，由下一次 scan 清理，与文档一致。
- **`TaskCreate` 工具参数契约**：误诊。项目源码与 `extension/shared/` 指令均无 `TaskCreate`，文档要求用宿主 todo 列表跟踪类型进度。
- **缺官方编排命令（`secguard orchestrate`）**：确认是能力空缺而非缺陷；批次数/范围切分仍由编排器计算，本次未新增命令。

### ds4.1 检视修复（40 项回源复核）

对 v0.9.2→HEAD 的 12 个提交做全量回源复核（`docs/ds4.1检视sgre-20261019.md`），逐项验证并修复真实缺陷。关键项：

- **uninit 自动确认精确化（修订本节的 macro-context 方案）**：上一版以"候选前后 ±8 行出现大写宏"降级 confirmed→suspected，既误伤无关宏（`a + 1 + MYMACRO(0)` 的 `a` 被拖下水）又漏掉取字段地址（`HTONBUF(&ipv6.hpfS6Addr32[0])`）。根因是 `hasOutputParamWrite` 只认 `&裸标识符`。现删除 ±8 窗口，改为精确识别 `&x`/`&x.f`/`&x[i]` 与 `x.f`/`x[i]` 退化传参（PP-06）。
- **global_invariants**：`nonZeroVars` 不再跨函数按裸名共享（PP-01 真除零漏报）；静态零初值/BSS 计入"可能为零"（PP-05）；复合赋值置 `allNonZero=false`（PP-04）。
- **divide-by-zero 常量折叠**：`*`/`<<` 折叠带 32 位宽度溢出/移位量判断，`(1u<<16)*(1u<<16)`、`1u<<32` 不再误判非零（EL-05/PP-03）；`sizeof_x` 前缀误判修复（PP-11）。
- **memory-leak**：容器逃逸仅当容器自身逃逸才成立（EL-01）、字段逃逸补 `base==varName`（EL-02）、getter-borrow 禁用命名启发式（EL-03）、typedef 标量识别（EL-06）、同名遮蔽 fail-open（EL-07）。
- **agent-native re-review 链路**：audit 计数以 `FinalStatus` 为准（RV-01）、三条 re-review 指令对齐（RV-02）、`--limit` 分批（RV-03）、`--review-json` 校验 auto-confirmed（RV-04）。
- **benchmark**：Phase 15/16 行号修正、汇总计数同步、补 CLI 端到端 re-review 契约测试。

### uninit 自动确认与 out-param 误报（CWE-457）

基于 nlog 生产扫描 `candidates/uninit/_index.md`（78 候选，5 个 `certain-uninit macro-context` 被 auto-confirm）诊断：

- **macro-context 不再 auto-confirm**：`HTONBUF`/`NTOHBUF`/`memcpy_s` 等 ALL_CAPS 宏展开的写入对流模型不可见，此前"每路径未初始化"被机器确认为 confirmed。现把 `macroContextDetector` 接入 `DefiniteInitFilter`，macro-context 候选一律降级为 suspected 交 AI 研判（对齐 null-deref 的 `macro_uncertain`）。消除 5 个确定性 auto-confirm 误报。
- **POSIX 时间转换 out-param**：`localtime_r`/`gmtime_r`/`localtime_s`/`gmtime_s`/`strptime` 加入 `outputParamInitializers`，`localtime_r(&t, &tm)` 后读 `tm.tm_year` 等字段不再被判为未初始化（此前与 `stat`/`gettimeofday` 同形却漏配）。消除 ~20 个 `local_tm`/`timeinfo`/`systime` 类误报。
- 回归夹具：`tc130_uninit_localtime_outparam.c`；测试 `TestUninit_LocaltimeOutParam`、`TestUninit_MacroContextNotConfirmed`。

### memory-leak 标量状态码与 getter 借用误报（CWE-401）

生产 `result.sarif` 的 memory-leak 子集 34 条 auto-confirmed 中 21 条是确定性误报，两类根因：

- **标量状态码当指针**：`bool ret = nlog_is_time_to_create_new(...)`、`uint32_t ret = nlog_disk_monitor_remalloc()`、`uint32_t resev2 = HpeDynmemAlloc(id, &pNewNode)`（真分配是 `&pNewNode` out-param）——`_new`/`remalloc`/`*_alloc` 名字启发式命中了返回状态码的函数，检测器未做类型校验。修复：`findScalarVarsFrom` 仅当基础类型是内建标量（`primitive_type`/`sized_type_specifier`）才跳过整变量目标；typedef 基础类型（`MsgPdu p` = `char **p`）fail-open。
- **getter 借用当分配**：`nlog_db_get_ctrl_item` / `nlog_get_ai_detect_stat_list` 等 get-or-create-and-cache 访问器返回注册表/缓存的引用。修复：`allocatorReturnFuncs` 不再把「返回前已逃逸（存入全局/静态/字段或交给容器）的指针」标为分配器包装器。
- 回归夹具：`tc131_memory_leak_scalar_status.c`、`tc132_memory_leak_get_or_create_borrow.c`。

### AI 复核 auto-confirmed 结果改为 agent 原生（移除外部 AI provider）

0.9.2 的 `secguard review-autoconfirmed` 走外部 HTTP AI（`[ai_review]` 配置 + `aireview`），与「AI 就是 agent」的架构冲突且未接入编排，已删除（命令 + `review`/`aireview` 包 + `[ai_review]` 配置）。二次复核现折回 security-auditor subagent 自身的 per-type 分类循环，复用已加载的 skill：

- `secguard report --list-auto-confirmed [--type]` 列出机器 auto-confirmed finding（含 `id`/`rule_id`/`snippet`）；`secguard report --review-json` 回写 `dismissed` 覆盖（`dismissed` 经 `EffectiveStatus` 从 `result.sarif` 抑制）。
- Bash 主机用两条命令；OpenCode-NGA（无 Bash）用新增的 `secguard_review` MCP 工具（`list_auto_confirmed`/`reviews`），已在 opencode + opencode-nga 双端注册并通过一致性检查。
- `VulnTypesToRuleIDs` 迁入 `planner`。回归测试 `TestAutoConfirmedReReviewLoop`。

## [0.9.2] - 2026-10-10

### 空运行检测器跳过（性能 P0-5）

- **`sizeof_misuse` / `unchecked_return` 空运行跳过**：启动前轻量预扫是否有触发形态（`sizeof(标识符)` 处于 size 上下文 / 存在 unchecked-return API 或分配器调用），无则跳过昂贵的跨文件 typedef 表与 passthrough 修复点。预扫出错时 fail-open 照常运行完整检测，不引入漏报。

### integer-overflow 截断累加器误报（CWE-190）

- **`unsigned_sub_underflow` 截断累加器抑制（P1-2）**：`size - count` 中 `count` 若只由截断式格式化包装器累加（`count += snprintf_truncated_s(...)` / `count = count + sprintf_s(...)`），则按契约 `count` 不超过 `size`，该减法不会下溢，不再发 `unsigned_sub_underflow`。仅匹配 `*truncated*`（含 printf/sprintf）与精确 `sprintf_s`/`vsprintf_s`，`snprintf`/`snprintf_s`（返回值可超界）不匹配，保持保守。回归夹具：`tc128_int_overflow_snprintf_accumulator.c`。

### race-condition 锁封装函数识别（CWE-362）

- **纯 lock/unlock 封装函数对（P1-4）**：`xxx_lock()`（函数体仅 `pthread_mutex_lock(&g_mutex)`）与 `xxx_unlock()` 视为与直接原语等价，位于两者之间的共享状态写不再被误报为 shared_data_race。仅当函数体只有 lock（或只有 unlock）调用、无其它调用时才识别为纯封装，关键段 helper 不算。回归夹具：`tc129_race_lock_wrapper.c`。

### resource-leak 自动确认误报修复（CWE-404）

生产环境反馈 0.9.2 的 resource-leak 自动确认（auto-confirmed）包含大量确定性误报，是"几乎无法使用"的主要原因。本轮针对两大非泄漏模式去掉自动确认（仍保留为 suspected 交由 AI 研判，不丢召回）：

- **锁配对（P0-1）**：`xxx_lock()` 内 `pthread_mutex_lock(&g_mutex)`、同文件 `xxx_unlock()` 内 `pthread_mutex_unlock(&g_mutex)` 的标准封装函数对，以及 `pthread_rwlock_rdlock/wrlock` 配对，不再标记 `definite`（跨函数解锁在本函数内不可证，不能 auto-confirm）。
- **全局/静态变量持有（P0-2）**：`g_handler = iconv_open(...)`、`g_handle = dlopen(...)`、`g_fd = epoll_create(...)` 及函数内 `static` 局部缓存等进程生命周期资源持有，不再标记 `definite`。`findLocalVarsFrom` 同步将 `static` 局部视为非局部（逃逸），消除 memory-leak / resource-leak 两侧的静态缓存误报。

### divide-by-zero 跨文件常量除数（CWE-369）

- **跨文件 `#define` 常量解析**：`x / NLOG_SECOND_PER_MINUTE` 这类除数宏定义在 `.h` 头文件时，此前每文件常量表看不到、被误报为"可能为零"。现改用 `buildGlobalConstants` 合并所有已索引文件（含头文件）的编译期常量（冲突值保守地降为"不确定"），头文件里的非零常量除数像字面量一样被丢弃。回归夹具：`tc127_divide_by_zero_crossconst/`。

### 生产内存分配模式识别（对齐 docs/req_内存分配释放典型性优化.md）

- **第三方 SDK 分配/释放名进入精确集合**：`VOS_Malloc_F` / `VOS_Free_F`、`HpeMemAlloc` / `HpeMemFree`、`VOS_Mem_Allock_F` / `VOS_Mem_ReAllock_F` / `VOS_MemFree_F` 加入 `BuiltinAllocators` / `BuiltinDeallocators`，使 null-deref 确认层与 double-free / UAF / unchecked-return 检测器像对待 `malloc/free` 一样精确对待这些跨仓库 SDK 宏，而非依赖 fail-open 命名启发式。
- **"封装成函数"包装器识别（新增能力）**：识别"函数体返回分配器结果"的包装器（`p = malloc(n); if(!p) return NULL; memset_s(...); return p;`），即使包装器名不含 `alloc`/`malloc` 子串，调用方的未释放结果也会被检出为泄漏（memory-leak）。这是 40+ 个仓库各自命名、但都"判空 + memset_s 初始化后返回指针"的共性形态。
- 回归夹具：`tc123_resleak_lock_pair.c`、`tc124_resleak_global_hold.c`、`tc125_prod_alloc_macros.c`、`tc126_passthrough_alloc_wrapper.c`。

### AI 复核 auto-confirmed 结果（新能力）

- 新增 `secguard review-autoconfirmed` 命令：对 sgre 判定为 `auto-confirmed` 的 finding 做一次独立 AI 复核，降低 pipeline 自动确认的误报、恢复 AI 研判价值。支持 `--scan-id` / `--type` / `--limit` / `--dry-run` / `--status` / `--output-json`。
- 复核结论复用现有 `findings.review_status` 第二遍字段：`false_positive` 映射为 dismissed（真正过滤）、`ai_confirmed` 映射 confirmed、`needs_more_evidence` 保守保留原 confirmed，并在 `result.sarif` 以 `review_status` 属性暴露供观测。
- `review_error`（复核调用失败）只写日志、不落库、不进 `result.sarif`：finding 保持未复核并在下次运行时自然重试，避免"复核失败却仍标 confirmed"误导用户。
- 完整复核审计（supporting/contradicting/missing 证据数组、模型/provider、prompt/schema 版本、源码 revision、confidence、耗时）合并进 `properties.review`，与 `auto_confirm_evidence` 共存，不污染原始机器结论。
- 扫描时记录源码 revision（`scan_runs.source_revision`），复核时校验 revision 一致性；payload 修复绝对路径解析与路径穿越防护。
- 新增 `[ai_review]` 配置：`provider` / `model` / `endpoint` / `api_key_env` / `timeout_ms` / `max_retries` / `budget_usd` / `cost_per_call_usd` / `prompt_version` / `schema_version`。

## [0.9.1] - 2026-10-09

### memory-leak 准确率收敛（CWE-401）

- **definite 通道扩展到不可达释放**：`hasLostResource` 证明泄漏路径后，即使存在 `free`/`escape`/`transfer` 行，只要这些行在 CFG 上从分配点不可达（无条件 return / goto 之后的死代码），仍判定为 definite leak 并 auto-confirm；条件分支内的释放保持 suspected（ML-01/18 扩展）。
- **compound assignment 不再当作分配**：`ret += CLI_NewDefineCmdElement(...)` 是算术运算而非存储分配，此前 `_new` 触发零配置分配器启发式导致 confirmed 误报。
- **output-param escape/free 识别**：`*param` 输出参数形态的分配逃逸（`*root = malloc(...)`）与释放（`*p` 的 free）被正确解包，消除跨函数所有权的漏报/误报。
- **config 驱动 `ownership_transfer_calls`**：新增 `[ownership_transfer_calls] names = [...]` 配置，项目自定义容器插入类函数（`list_push_back`/`dict_set`/`buffer_append` 等）在 CLI 启动时注册进 apikb，指针传入即视为所有权逃逸而非泄漏，替代原有硬编码。

### SKILL 对齐

- `extension/shared/skills/memory-leak/SKILL.md` 从通用方法论重写为对齐 detector 实际行为：真实事件（MEMORY_ALLOC / MEMORY_RELEASE）、definite 通道、confirmed/suspected/false-positive/dismissed 判定表，并补充别名释放、cast 释放、escape 变体、隐式分配器、self-realloc、goto cleanup、RAII 路径级等 false-positive 场景。

## [0.9.0] - 2026-10-08

### 出口前内存与空指针收敛

- **uninit**：字段写目标和取地址表达式不再被当成未初始化读取，修复 `que_list->field = ...` 与 `&struct.field` 两类 pipeline-proved 误报。
- **null-deref**：三态 return-nullability 模型补齐直接调用结果路径（`f()->x` / `*f()` / `f()[i]`），never-null 直接丢弃、known-nullable 自动确认；修复 `function_summary` 空文本列导致 planner 退回 fail-open 的精度降级。
- **null-deref triage**：`caller_null` 中仅“调用方实参未证明非空”的候选在 AI 前直接收敛；字面量 `NULL` 调用和带具体来源行的候选继续保留。
- **null-deref guard/macro triage**：短路判空条件内的解引用（`p == NULL || p->field`）前置收敛；无具体 NULL 来源行的 macro-context 候选不再进入 AI。
- **allocator/deallocator 语义**：扩展零配置识别到 `_new` / `_create` / `_dup` / `strdup` 与 `_destroy` / `_delete` / `_cleanup` / `_recycle`；统一 `calloc/zmalloc/zalloc` zero-init 判定。
- **memory-leak**：deallocator 多参数只消费释放实参；`put/push/enqueue/register/insert/append/store/send/add` 等调用型所有权逃逸不再误报为泄漏。

### 切换到自维护 tree-sitter-c fork + 原生解析 GNU C 扩展

- `go.mod` 将 `github.com/tree-sitter/tree-sitter-c` 替换为 `github.com/DannyAn/tree-sitter-c v0.24.4`（fork）。
- 原生解析 GCC `typeof`（`typeof_specifier` 四种拼写），移除先前的 GCC typeof 预处理重写链。
- 补齐 6 类此前 `HasError()=true` 的 GNU C 语法（B1-B6）：
  - B1 变量声明后置 `__attribute__`（`int g __attribute__((aligned(16))) = 0;`）
  - B2 `typedef` 级 `__attribute__`（`typedef int __attribute__((vector_size(16))) v4si;`）
  - B3 `enum` 级 `__attribute__`（`enum E __attribute__((packed)) { ... };`）
  - B4 标签级 `__attribute__`（`L: __attribute__((cold));`）
  - B5 GNU case range（`case 1 ... 5:`）
  - B6 computed goto（`void *p = &&L; goto *p;`）

### sgre 检测层适配（22 处）

- v0.24.4 把 `attribute_specifier` 插进 `init_declarator` 的 declarator 与 value 之间，原先用位置索引 `NamedChildren()[1]` 取 initializer 的 22 处检测/图/规划点会误取到 attribute，导致带 `__attribute__` 的初始化（malloc / 显式 NULL / 别名 / 常量源）被漏检。
- 新增 `parser.Node.AssignParts()`：对 `init_declarator` 按字段名（declarator/value）取，对 `assignment_expression` 保持位置索引。
- 统一替换 22 处：null-source / memory-leak / resource-leak / double-free / uninit / unchecked-return / buffer-overflow 检测器，graph alias/interproc，planner uninit-flow/null-flow。
- 新增回归测试：`tc121_attribute_init.c` + `AssignParts` 单测，锁定 `char *lp __attribute__((aligned(16))) = malloc(10)` 等场景不再漏报。

## [0.8.2] - 2026-09-30

### 厂商审计误报修复（174 FP → 0）

基于厂商对 v0.8.1 的审计报告（175 findings，174 false positive，99.4% 误报率），系统性修复全部误报根因。

#### 跨文件宏常量折叠（P0，72 FP）

- `CollectConstantSymbols` 新增 `Merge` 方法，`returnSummaryResolver` 接入 `globalConsts` 跨文件全局常量集，`buildGlobalConstants` 扫描所有文件的 `#include` 链收集宏/枚举常量。
- `integer_overflow` 接入 `ConstantEnv`：`MACRO1 * MACRO2` 不再误报为 var*var overflow。
- 影响：divide-by-zero 48 FP + integer-overflow 24 FP 消除。

#### divide-by-zero 全局不变量（DBZ-1/2/3，11 FP）

- 新增 `global_invariants.go`：扫描所有函数识别"全局变量在零值守卫后被赋值"（`if (x == 0) return; g = x;`）和"配置默认值传播"（`if (x == 0) x = DEFAULT; g = x;`）模式。
- `filter_range.go` 接入全局不变量，对全局变量除数检查非零不变量。

#### use-after-free 条件 free + CFG 可达性（UF-1，9 FP）

- `anyFreeReachesFallthrough` 改为 `allFallthroughPathsFree`（must 分析）：`if (cond) free(p);` 正确识别为条件性 free（false 分支不 free），不再误标为无条件。
- `use_after_free.go` 的 `inOrder` 快速路径改为始终检查 CFG 可达性（当 CFG 节点不同时），捕获互斥分支中 use.line > free.line 但 free 不可达 use 的情况。

#### integer-overflow 窄类型 + 惯用法 + 溢出检查（IO-1/2/3，37 FP）

- `isWideIntegerType` 扩展含 uint16_t/uint8_t，窄类型乘积不溢出。
- `sizeof(header) + len` 加法惯用法识别为安全模式。
- 新增 `hasOverflowCheckGuard`：识别分配器包装器溢出检查 `if (n > MAX / sz) return NULL; ... n * sz` 模式。

#### unchecked-return 代码形态变体（CR-1，12 FP）

- `bareConditionVars` 拆解 `||`/`&&` 组合中的 `!var` 子项（延迟合并检查惯用法）。
- `checkedVars` 新增 switch 语句和位运算 `&` 条件识别：`v = read(); switch(v)` 和 `if (v & ERROR_MASK)` 不再误报。

#### path-traversal 常量路径 + 包装器（PT-1，12 FP）

- 编译期常量宏/枚举路径不标记为 attacker-controlled。
- `isPassthroughPathWrapper` 识别纯透传包装函数（`return fopen(p, F_OK) == 0`），不在定义处标记。

#### resource-leak 宏错误码（P1-1，10 FP）

- `isErrorCheck` 识别宏错误码 `!= SQLITE_OK` / `!= ERR_SUCCESS` 等，不再仅匹配 `!= 0` / `< 0` / `== NULL`。

#### dangerous-function 常量参数（P1-2，3 FP）

- `inet_addr("127.0.0.1")` 等常量参数豁免：纯字面量参数不是外部输入。

#### double-free 互斥 if + injection 透传包装器（DF-1/INJ-1，2 FP）

- `filter_double_free` 分析独立 if 语句的条件互斥性。
- `filter_taint_source` 识别非 static 透传包装器，区分 SQL 构造点与执行点。

#### signed-compare 死分支降级（SC-1，1 FP）

- `u < 0`（always false，死分支）从 confirmed 降级为 suspected：`tautology=dead_branch` 属性区分死分支和恒真分支（`u >= 0` 可能掩盖缺失 bounds check，保持 confirmed）。

### 回归测试

- 新增 `zz_global_invariants_test.go`、`uaf_conditional_free_test.go`、`unchecked_return_form_test.go`、`zz_int_overflow_guard_test.go` 等精确 fixture 与收敛断言。
- 全量测试 + nosqlite 子集 + benchmark 全部通过。

## [0.8.1] - 2026-09-30

### Issue #122 四子链路检视修复

- **divide-by-zero**：区间 join 对缺失 fact 回退 top，`if (c) d = 0; x / d` 不再被假 confirmed；`if/else` 分支区分 consequence/alternative；static 函数参数零传播按文件隔离。
- **unchecked-return**：返回值作为实参传递不再误升 confirmed；三目判空与 `assert` 守卫纳入检测与 planner 两侧判定。
- **uninit**：识别本地指针别名写（`int *px = &x; *px = 5`）；heap/struct confirmed 通道复用 output-param 降级护栏。
- **null-deref**：显式解引用形状 `*(T*)p` / `*(p)` / `*p++` 结构化解包；`p = (T*)NULL / (T*)0` 识别为 definite null；`assert(p != err0)` 不再误判非空守卫。

### 回归测试

- 补充 DBZ-01/02/03、CR-01/02/03、UN-08/09、ND-01/05/08 的精确 fixture 与收敛断言。

## [0.8.0] - 2026-09-26

### 误报 / 漏报修复

本轮集中修复 uninit、memory-leak、use-after-free / double-free / resource-leak、buffer-overflow / out-of-bounds 五条链路的确定性误报/漏报与 confirmed 精准性问题。

#### uninit（CWE-457）

- heap subscript 读、嵌套字段（p->inner->len）、calloc 零初始化、memset sizeof(type)、宏名启发式、数组元素局部初始化、shadowing 作用域、条件写、lazy-init 形态逐项修复；heap/struct 接入 planner 字段级收敛（field granularity）+ confirmed 通道。

#### memory-leak（CWE-401）

- 别名释放（free(q) 且 q=p）、cast 释放（free((void*)p)）、cast escape（g=(T*)p）、词边界 null-guard / error-return 判定、非 g_ 前缀全局 escape、隐式分配（strdup/asprintf/getline/realpath）、realloc 失败丢旧块、realloc-into-temp 消费、函数级 RAII 豁免粒度、cast 返回转移；新增 definite-leak 标记 + confirmed 通道。

#### use-after-free / double-free / resource-leak

- cast 释放实参解包、guard 词边界（positiveGuardOn）、address-of 解包（lock((T*)&m)）。

#### buffer-overflow / out-of-bounds（CWE-120/CWE-125）

- 常量索引 radix（hex/octal/suffix）、宏 loop bound、loop 索引偏移（arr[i-1]/arr[i+1]）、无关 bounds-check 误抑制、format 字面溢出、read/recv/fread 惯用法、subscript 读写 AST 判定、memcpy 源 sizeof 值拷贝、字节/元素单位归一、calloc/realloc 容量、数组作用域 shadowing；confirmed 精准性修复 + 回归测试。

### 文档与基准门禁

- **用户文档对齐 24 个注册类型**：`QUICKSTART.md` 此前停留在 20 类、20/22 个 skill、v0.3.2/v0.6.1 版本号，并索引了不存在的 OpenCode 安装路径；`CLAUDE.md` 的「Supported Vulnerability Types」停留在 22 类。现全部对齐 `secguard types`（24 类），并补上 `argument-type` / `data-representation` / `dangerous-function` / `signal-handler`。
- **README（中/英）Usage 重写**：区分全量扫描（`/secguard-clang/secguard`）与增量检视（`/pr`、`/mr`、`/diff`），并写明各平台命名空间分隔符（OpenCode `/`、Claude Code/CAC `:`）。
- **基准门禁 `validate-benchmark.py` 修复两处静默缺口**：① `DETECTOR_TO_TYPE` 补 `memory.double_free` 映射——`P14B-01` 用例的 detector 标签此前未映射，`--selftest` **直接失败**；② `CWE_TO_TYPE` 补 `CWE-686`/`CWE-843`——`--coverage` 此前按 22 个类型枚举、静默漏掉 `argument-type`/`data-representation` 两个**零覆盖**类型，还会打印「every registered vuln type has both」。现按 24 类枚举，零覆盖类型显式报 `ZERO COVERAGE` 并以非零退出。
- **`benchmark.md` 规模表按 ground truth 重算**：133 用例 / expect-finding 74 / expect-no_finding 59 / 覆盖 22/24 类；并注明分 Phase 数字为历史记录、总计以 `--coverage` 为准。
- **`quickstart.md` → `QUICKSTART.md`**：仓库实际跟踪的是小写文件名，而 `CLAUDE.md` / `AGENTS.md` 引用大写名，在大小写敏感的平台（如 GitHub 网页端）会解析失败。

## [0.7.9] - 2026-09-24

### 误报修复

生产环境扫描 805 文件 / 5438 函数 / 163533 行时发现的两类问题：null-deref 候选爆炸（1800+ 候选，最终只确认 80 条，端到端 90 分钟）与 unchecked-return 对 `(void)` cast 的 allocator-heuristic 函数误报。

#### unchecked-return（CWE-252）

- **`(void)` cast 对 allocator-heuristic 函数误报**：`HpeDynmemAlloc(id, &new_node)` 通过 out 参数分配内存且后续有判空，但名字含 "Alloc" 被 `apikb.IsAllocator` 启发式匹配，`(void)` cast 被忽略 → 误报。修复：新增 `isVoidCast(call)` helper，对 IsAllocator 启发式匹配的函数（非 `IsDeclaredAllocator`、非 `uncheckedReturnAPIs`、非 passthrough），`(void)` cast 跳过检测。`malloc`/`calloc`/`fopen` 等已知函数的 `(void)` cast 仍报。

#### null-deref（CWE-476）

- **indexer 不索引函数声明返回类型 → 外部函数 fail-open → 候选爆炸**：indexer 只索引 `function_definition` 不索引 `declaration`（prototype）→ `retTypes` 不含外部函数 → `detectExternalCall` 返回类型过滤失效 → 所有外部函数调用 fail-open 产生 NULL_VALUE event → 1800+ 候选进 AI。修复：新增 `function_declarations` 表专门保存函数原型及返回类型，`functions` 表只保留真实函数定义；null-source 与 unchecked-return 采用“定义优先、声明兜底”的返回类型解析。这样既能让返回非指针类型的外部函数（`printf`/`strlen`/`getpid` 等）参与过滤，又不会把 `.h` 原型伪装成无函数体的定义污染 call graph、detector 和 planner。
- **`assert()` 不被识别为 null-guard → guard 漏检**：`assert(p != NULL)` 语义上是 null guard，但检测器不识别 assert 模式 → 已被 assert 保护的指针仍产生 null-deref 候选。修复：新增 `detectAssertGuards`，识别 `assert(p!=NULL)` / `assert(p)` / `assert(p!=NULL && q!=NULL)` 三种模式，产生 ASSERT_GUARD event，scope 从 assert 行之后到函数末尾。

#### integer-overflow（CWE-190）

- **普通函数实参中的无符号减法下溢漏报**：`query(..., service_cnt - (*query_cnt), ...)` 中两个 `uint32_t` 操作数可能下溢，但原检测器只覆盖 size 计算和边界判断中的算术，且明确跳过减法 → 无任何候选。修复：新增 `unsigned_sub_underflow` 类别，解析参数/局部变量/typedef 的无符号类型，覆盖直接参数、`*ptr` 和 `ptr[i]` 三种形态；排除有符号减法、常量减法、同一变量相减和 `rhs <= lhs` 已保护场景。该类候选进入 AI 复核，不自动确认。

## [0.7.8] - 2026-09-23

### 误报修复

生产环境 `typeof` 引入的 unchecked-return 误报收尾 + GLM 第三轮检视清单（4 MAJOR / 6 MINOR / 4 未深究）逐条核验与修复。核心是：GCC/Clang 的 `typeof` 全拼写覆盖、多处静默吞错改错误传播、以及作用域遮蔽导致的两类契约检测器误判。

#### unchecked-return（CWE-252）

- **GCC `typeof` 拼写覆盖不全**：`preprocessGccExtensions` 此前只认裸 `typeof`，`__typeof` / `__typeof__` / `typeof_unqual` 仍使 tree-sitter-c v0.24.2 解析出 `hasError=true` 的破碎 AST → unchecked-return 误报。修复：预处理识别全部四种拼写（最长优先 + 词边界保护），并**跳过字符串/字符字面量与注释**，不再静默改写 `"use typeof(x)"` 这类文本。
- **passthrough wrapper 绕过 fail-closed 返回类型检查**：passthrough fixpoint 用含 "alloc" substring 启发式的 `apikb.IsAllocator` 把 `void w(){ return is_allocated(p); }` 这类 void 函数标成 passthrough，裸调用绕过返回类型检查 → 误报。修复：passthrough wrapper 也走返回类型检查（`void *` 通过、void/scalar 跳过）。

#### 契约检测器作用域遮蔽（CWE-686 / CWE-843）

- **跨作用域同名遮蔽**：`resolveScopedVar` 只按"最近声明行"解析，嵌套块结束后仍解析到内层（已出作用域）声明，导致 argument-type / data-representation 对 `(T *)&x` / 比较器元素深度误判。修复：`scopedVarDecl` 增加作用域结束行，解析只认 `line <= end` 的声明。

### 健壮性修复（错误传播，GLM 第三轮 R-01/R-04/R-07 + 未深究项）

- **7 处 `ListEventsByIDs` 错误被 `_` 丢弃**：taint-source / range / uninit-flow / shared-access / lock-order / double-free / lifetime 过滤器全部改为错误传播（planner 统一 log + 保守 keep）。
- **interprocedural `loadDerefLines`**：缺失 location 的 deref 事件静默用 `line=0`，被 `paramUnguarded` 判成未受保护 → caller_null 误报。修复：跳过无 location 的事件。
- **`scan.go` `json.MarshalIndent` 吞错**：两处成功路径改为检查错误、失败返回非 0。
- **3 处 store 查询吞错**：hardcoded-secret 的 per-call `ListFunctions`（顺带消除 N+1）、filter_nullable_source 的 `ListFunctionsByIDs` / `ListSummariesByFunctionIDs` 全部改为错误传播。

## [0.7.7] - 2026-09-22

### 误报修复

三个生产环境狗粮测试发现的误报，涉及 unchecked-return、use-after-free、double-free 三类检测器。

#### unchecked-return（CWE-252）

- **GCC `typeof` 表达式导致 AST 破碎**：tree-sitter-c v0.24.2 不支持 `typeof` 关键字，`typeof(x) v = (typeof(x))malloc(...)` 被解析为碎片化 AST，`malloc` 调用脱离赋值上下文 → 误报 unchecked-return。修复：parser 层预处理 `typeof(expr)` → `void *`（空格填充保持行列号），恢复正确 AST。
- **多重赋值只取最内层目标**：`a = b = malloc()` 中检测器只取 `b`，漏掉对 `a` 的判空检查 → 误报。修复：`assignedVarsOfCall` 收集赋值链所有目标，任一判空即抑制。
- **alloc-name 启发式 fail-open**：名字含 "alloc" 但非 allocator 的外部函数（如 `storage_spec_generator_log_allocate_size_init`）被 fail-open 误报。修复：改为 fail-closed，要求返回指针类型才报。

#### use-after-free（CWE-416）

- **`IsDeallocator` 启发式 fail-open**：`poiner_in_bc_cache_free(cache_id)` 以 "free" 结尾被启发式命中，整数 ID 参数被标记为已释放 → 后续同名参数调用被误报 use-after-free。修复：启发式命中的函数要求函数摘要确认参数被 free 才产生 freeSite，外部函数 fail-closed。

#### double-free（CWE-415）

- **`IsDeallocator` 启发式遍历所有参数**：`seccloud_send_list_free(ptr, max_num)` 以 "free" 结尾被启发式命中，第二个参数 `LOGSEND_MAX_NUM`（整数常量）被标记为已释放 → 两次调用产生同名 free 事件 → 误报 double-free。修复：启发式命中的函数只标记函数摘要确认的参数，外部函数 fail-closed。

## [0.7.6] - 2026-09-20

### Contract 契约检测（Phase 1）

新增三个 Contract pattern，落地为证据驱动的检测能力，不新增平行基础设施：

- **argument-type（CWE-686，explicit）**：直调 + 显式指针 cast，检测「指向对象类型不兼容」——`bool*→uint*`、`uint32_t*→uint64_t*`、`int↔float`。过滤 `void*`/`char*`/同类型/同尺寸整数等合法转换；变量按作用域就近解析，避免跨作用域同名变量误判。`suspected`，AI 判定 intent。
- **data-representation（CWE-843，implicit）**：`qsort`/`bsearch` comparator 对类型擦除元素做错误对象表示解释（`*(const char **)a` vs `(const char *)a`）。跨调用边界的配对分析（call site + comparator）做指针深度比较，guard 过滤。`suspected`。
- **nullability（复用 null-deref，implicit）**：新增 `caller_null` 跨函数 NULL 传播——参数被无 guard 解引用时，若 caller 传字面 NULL 或未证非空的变量则命中 `suspected`，全 caller 支配性判空则过滤。只出 `suspected`，绝不 auto-confirm。

### 修复

- **integer-overflow 误报**：删除 `size_add_overflow`/`size_sub_overflow`（`malloc(n + 1)`、`malloc(n - 1)` 等 null 终止符/off-by-one 噪声）；`size_mul_const_overflow` 仅保留字面乘数 `>= 256`（`n * 1024`/`n * 4096` 保留，`n * 2`/`n * 4` 剔除）；保留 `n * m`/`n * sizeof(T)`/`calloc(n, m)` 经典 CWE-190。

## [0.7.5] - 2026-09-19

### GLM 检视闭环（`GLMFlash检视问题_20260919.md` 66 条意见复核）

66 条检视意见逐条回源验证：36 条为真实缺陷并修复，30 条判定为误诊/已修复/纯建议/死代码并忽略。全部为 bugfix，无 API/协议变更。

#### 确定性漏报 / 数据丢失（CRITICAL）

- `planner/filter_extended`：`openat` 既是安全函数又是 path-traversal sink，此前所有 `openat` 路径穿越候选被 SafeFunctionFilter 确定性丢弃 → 为 `path_traversal` category 加豁免。
- `evidence/null_source`：`getKnownFunctionNames`/`getNullableReturnFunctions` 静默吞掉 `ListFunctions`/`GetSummaryByFunction` 错误，造成 NULL_VALUE 误报洪泛与可空返回值漏报 → 错误传播 + 日志留痕。
- `cli/report` + `report/findings`：审计去重 key 缺 `variable`，同位置不同变量的 finding 被静默合并 → 两处 key 补 `variable`。
- `report/sarif`：verdict-stage 把 category CWE（CWE-88/93 等）规范化回 canonical（CWE-78），result.sarif 丢具体 CWE → 保留 DB 原始 RuleID。
- `cli/diff`：final_count/candidates_by_type 用变量级 `len()`，与 scan 路径位置级口径不一致导致终态误判无限重跑 → 统一 `distinctFindingLocations`。
- `cli/report`：`--write-json`/`--review-json` 批量写后不 sync，`findings/` 与 DB 不一致 → 提交后逐条 sync。

#### 误报 / 漏报 / 静默失败（MAJOR）

- `evidence/macro_summary`：free 宏只匹配 `free(p)`/`free (p)`，漏 `free( p )` 等空格变体 → 正则匹配。
- `planner/filter_double_free`：同名变量跨作用域合并导致 double-free 误报 → 声明式重赋值注册 kill。
- `evidence/interprocedural`：NULL_GUARD 不提取 guard scope，scope 外解引用漏报 → scope 感知判定。
- `planner/filter_extended`：command_injection + execv* 且 VariableName 为空（非裸路径表达式）被安全函数误丢 → 移除 VariableName 条件。
- `planner/filter_taint_source`：sql_injection 非 static 函数的 const char* 参数被丢弃（外部 caller 可传 taint）→ 与其它类型一致保守 keep。
- `planner`（taint_source/range/lock_order/shared_access/uninit_flow）：逐候选 `GetEventByID` N+1 查询 → 批量 `ListEventsByIDs`。
- `cli/report`：单条 `--write` 允许 dismissed 落库；fingerprint 在路径规范化前计算 → 对齐批量路径。
- `db/crud_scan_stats`：`InsertScanStat` 无 busy-retry，调用方失败仅 Warn → `withBusyRetryID` + 硬失败。
- `cli/report`：dismissed 候选不标注 candidate 文件，重复消耗 AI → 标注 dismissed。
- `cli/scan`：`ListFindingsByScanID` 失败静默报告 0 条；scan_runs.final_count 口径不一致；三处写失败仅 Warn → 留痕/硬失败/口径统一。
- `cli/diff`：`UpdateReviewSessionStatus` 吞错 → 错误处理。
- `graph/control_flow`：build 递归无深度限制 → 深度护栏；switch 空 case fall-through 边缺失 → 空 case 透传。
- `graph/helpers` + `evidence/detector`：forEachFile 不检查 ctx.Done → 取消可中止扫描。
- `macros`：宏体字符串/注释内误匹配参数名 → 先剥离字面量与注释。
- `git`：diff 超长行静默截断 → 检查 `sc.Err()`。

#### 小修（MINOR）

- `evidence/use_after_free`：同行 `free(p); p->x` 漏报（列号比较）；间接别名链漏报（别名闭包）。
- `db/crud_scan_runs`：`SetScanRunAIDuration` 0 行静默成功 → 检查 RowsAffected。
- `db/crud_findings`：空 rule_id 绕过 CWE 白名单 → 拒绝空值。
- `parser`：CloseAll 泄漏共享 parser → 释放。

## [0.7.4] - 2026-09-17

### 注入类多 CWE 覆盖（CWE-88/91/93/117）

`injection` 一个 vuln_type 现覆盖 6 个 CWE，按事件 category 区分：

- **argument_injection (CWE-88)**：`execv*`/`posix_spawn*` 的 argv 数组含非常量元素。
- **xml_xpath_injection / xml_injection (CWE-91)**：`xmlXPathEvalExpression` 等 XPath 求值、`xmlSAXParseDoc` 等 XML 解析。
- **crlf_injection (CWE-93)**：向协议头上下文（sock/conn/resp/header，或格式串含 `\r\n`/`Header:`/`Set-Cookie:`）写入非常量值。
- **log_injection (CWE-117)**：`syslog`/`vsyslog` 或 log 上下文写入非常量消息。

新增 4 个探测器 + apikb 的 sink/sanitizer 表；`VulnTypeSpec.CategoryCWEs` 让 `CWEForCategory`/`TypeForCWE`/`AllCWEs`/SARIF/auto-confirm 按类别解析 CWE；`injection/SKILL.md` 覆盖 6 个 CWE 与边界消歧（CWE-78 vs CWE-88、CWE-93 vs CWE-117）。

### safe-function 扩展（sprintf_s/snprintf_s/vsnprintf_s）

注入探测器把 `sprintf_s`/`snprintf_s` 及 `_s` 变体纳入格式化缓冲区追踪，避免 `sprintf_s(cmd, ..., user); system(cmd)` 漏报。

### uninit：字段敏感堆部分初始化

`detectHeapUninit` 从「一次成员写入即整体已初始化」改为按成员路径跟踪（whole-block memset 与 per-member 写入分离），`p->status=1; use(p->len)` 不再被误判为已初始化。

### dismissed 不持久化（#97）+ AI 阶段完成标记

`report --write-json` 不再为 dismissed 候选写 findings 行（消除写延迟），返回 `skipped_dismissed`；`scan_stats` 新增 `ai_stage_status`（pending/done/failed），由 `report --complete-type <type> --scan-id <id>` 标记；`status --per-type` 以 `ai_stage_status` 为权威信号；审计报告去掉 dismissed/准确率指标；`--write-json`/`--review` 部分写入时返回非零退出码。

### GLM 检视修复（FN/FP/静默失败）

- `crypto_misuse`：`isKeyName` 按词元识别 key（`keyboard`/`turkey`/`monkey` 不再误判）。
- `null_source`：malloc 按 callee 精确匹配（`pre_malloc_log` 不再误判为分配）。
- `race_condition`：共享状态写入按 LHS 变量名（`x = global_lookup()` 不再误判）。
- `graph/interproc`：匿名参数 `continue` 而非 `break`，不切断后续参数数据流。
- `graph/ownership`：`freopen`/`HeapFree` 释放第 3 参数；补充 `munmap`/`g_free`/`av_free`/`xmlFree`/`sqlite3_free`/`kfree` 等释放函数。
- `graph/lock_order`：补充 rwlock/spinlock/SRW/mtx 锁。
- `config`：目录名 `secguard.toml` 不再被误当配置；配置读失败显式告警。
- `release/lib.sh`：缺失 include 直接失败，不再把 `{{include ...}}` 原文打进产物。

### 零配置分配/释放包装识别

分配/释放识别统一到 `apikb`，分两层：精确层（内置 `malloc/calloc/realloc/free` + 可选 `[allocators]/[deallocators]` 配置）与宽松层（名字含 `alloc`/`free` 即视为分配/释放，fail-open 标 suspected 交 AI 研判）。零配置覆盖 `nat_malloc`/`VOS_MALLOC`/`nat_free`/`VOS_FREE` 等包装——不再漏报 `nat_malloc` 泄漏、不再把 `nat_free` 误报为泄漏。

### 检视修复（本轮人工复核）

- 补 `scan_stats.ai_stage_status` 的 `ensureColumn` 迁移（复用旧库时 `--complete-type`/`status --per-type` 不再 `no such column`）。
- `--write-json` 退出码改为 `len(errs)>0`（校验丢弃也非零退出）。
- CRLF `fputs(str,stream)` 与 log `fputs`/`fwrite` 的流参数位置修正。
- 删除重型 CHECK 约束重建迁移（`migrateCheckConstraints`/`rebuildTableForCheck`），保留轻量 `ensureColumn`。
- `apikb` 的 `xmlXPathCompiledEval` 注释与实现对齐。

## [0.7.3] - 2026-09-16

> 对 v0.7.2 那个 null-deref 漏报做**设计层面的完整审视**，把 return-nullability 分析的同类缺口一并根治（不只是补一个 field_expression 点），并把本轮所有"留待后续/暂缓"的项全部闭环。

### return-nullability 分析全面 fail-open（p0/p1 根治）

`exprReturnsNullable`（`computeRetNullable` 定点分析里判断"函数返回值是否可能为空"）此前对一类"产出指针的表达式"直接判非空。本轮把它改成**保守完备**：

- **判为非空（可证非空）**：数字/字符/字符串字面量、`true`/`false`、`sizeof`、`&x`（取地址，`pointer_expression` 且 `&` 前缀）。
- **判为可能为空（fail-open）**：`NULL` 字面量、`field_expression`（`return g_space.shell_conf`，NULL 初始化）、`subscript`、`*p` 解引用、`return 外部调用`（开放世界：仅声明未定义的函数返回结果不可证非空）、条件/二元/一元表达式、指针形参、到达可空源的标识符。
- **定点内调用仍精确**：`return f()` 里 f 是扫描内已定义函数时仍按定点解析（可证非空才非空）；f 是外部函数才 fail-open。

这补齐了 v0.7.2 只覆盖 `field_expression` 的缺口——`get_config() { return external_getter(); }`（委托给外部函数的 getter）此前同样漏报。

### 设计结论（对 GLM 报告 p0–p3 的完整审视）

| 项 | 结论 |
|---|---|
| p0「未知默认非空」 | ✅ 已根治：`exprReturnsNullable` 全面 fail-open（见上） |
| p1「computeRetNullable 深度不足」 | ✅ 已根治：field/subscript/deref/外部调用 均识别 |
| p2「return_type 解析丢 `*`/存宏名」 | ✅ **已修复**：`extractFunction` 现在（a）对 `NO_HCFI uint32_t f()` 这种宏前缀，从 ERROR 节点恢复真实返回类型 `uint32_t`；（b）`pointer_declarator` 时给 return_type 追加 `*`，`char *`/`T *` 不再与标量 `char`/`T` 混淆（`TestIndexer_ReturnTypeMacroPrefixAndPointer`） |
| p3「variables 表为空」 | ✅ **闭环（非缺陷）**：`variables` 表是 schema/CRUD 里未被任何 detector/planner 消费的**遗留死表**——null-deref 链的数据源是 `null_flow.go` 的流分析 + `function_summary` 种子，不依赖 variables 表；GLM 报告"过滤器完全依赖 function_summary"是对架构的误读。无需填充 |
| function_summary 覆盖率 10.5% | ✅ **属预期**：`function_summary.return_nullable` 只是"字面 `return NULL`"的**种子**，真正的分析是 planner 的 `computeRetNullable` 定点；覆盖率低是因为种子稀疏，不影响定点收敛 |

### 同期闭环的其余遗留项（本轮一并收口，无遗留）

| 项 | 结论 |
|---|---|
| C5「pipe/socketpair fd 泄漏」 | ✅ **已修复**：`pipe(fds)`/`socketpair(fds)` 的 out-param 数组形态现在把 `fds[0]`、`fds[1]` 各记为独立资源，`close(fds[0])`/`close(fds[1])` 逐个匹配释放（`TestResourceLeak_PipeArrayFds`，fixture `tc117`） |
| P1「bounds 抑制的 else 分支过近似」 | ✅ **已修复**：重赋值守卫 `if (x==0) x=1;` 现在检查 else 分支——`else x=0` 会破坏"非零"不变量，不再建立 `nonZeroAfter`（`TestAnalyzeBounds_ElseBranchReassignKillsNonZero`） |
| P4「injection ConvergeKey 注释误导」 | ✅ **已修正**：注释改为如实说明"同 category 同变量的双 sink 是同一 tainted 变量、故意合并；不同 category/变量才分开" |

### 回归

- `TestNullDeref_GlobalFieldReturnIsNullable`（ND-07：全局字段返回）
- `TestNullDeref_ExternalCallReturnIsNullable`（ND-08：外部调用返回）
- `TestNullDeref_AddressOfReturnIsNotNullable`（`&x` 取地址仍判非空，防精度回退）

### 补充修复：直接解引用函数返回值（call-result direct deref）

v0.7.3 prepare 后生产验证发现：`p = get_shell_cfg(); p->field` 已解决，但 `get_shell_cfg()->field`（无中间变量、直接在调用点解引用返回值）仍漏报。

- **根因**：`DereferenceDetector` 对 `f()->field` / `*f()` / `f()[i]` 形态，`extractBaseOperand` 把 variable 提取为整段 call 文本（如 `"get_shell_cfg()"`）而非可追踪标识符。`NullableSourceFilter` 按 variable 名做 reaching 分析查不到任何 null source（`callResultNullSources` 只把 null source 挂在 `p = f()` 的 lhs 变量名上），候选被 dismiss，到不了 AI 研判。`retNullable`（已算出哪些函数可返回 null）就在手边却没被这类候选消费。
- **修复**（5 文件）：detector 识别 call base 写 `is_call_result_deref`+`callee` props（排除宏调用站点的 ERROR child 误识别）；`NullableSourceFilter.Apply` 对这类候选直查 `retNullable[callee]`（true→kept suspected，false→dismiss），绕过 per-variable reaching。候选 kept 后走已有 `nullable_source` 证据片段 → AI 二元判决，与已解决形态同路径，"AI 研判后不遗留 suspected"准则不破坏。
- **形态覆盖**：`f()->field` / `*f()` / `f()[i]` 三种直接解引用 + `&g_config` 直接解引用 precision。

### 回归（补充）

- `TestNullDeref_CallResultDirectDeref`（ND-09：`f()->field` 直接解引用）
- `TestNullDeref_CallResultDirectDerefStar`（ND-10：`*f()` 直接解引用）
- `TestNullDeref_CallResultDirectDerefSubscript`（ND-11：`f()[i]` 直接解引用）
- `TestNullDeref_CallResultDirectDerefAddressOfNotNullable`（`&x` 返回值直接解引用仍判非空，防精度回退）
- `TestNullDeref_CallResultDirectDerefExternal`（**开放世界补漏**：直接解引用外部函数返回值 `external_getter()->x` 也 fail-open，见下）

### 直接解引用的开放世界补漏（对上一提交的修正）

上一提交对"直接解引用返回值"用 `retNullable[callee]` 判定，但 `retNullable` 只收录**扫描内已定义**的函数——外部函数（声明未定义）永远不在其中，`retNullable[callee]=false` 会把 `external_getter()->x` 这类**外部调用直接解引用**误判为"非空"而丢弃（封闭世界）。本轮把 `definedNames`（扫描内已定义函数名）一并透传：`definedNames[callee]` 为真才按 `retNullable` 精确判定；为假（外部）则 fail-open 判 suspected，交 AI 研判。

## [0.7.2] - 2026-09-16

> 0.7.2 紧急修复：生产环境验证发现 null-deref 致命漏报。

### 修复：返回全局结构体字段的函数被误判为"非空"（null-deref 漏报）

- **根因**：`exprReturnsNullable`（`nullable_source` 过滤器的过程间 return-nullability 分析）只识别 `return NULL` / 分配器调用 / 指针形参 / 括号与转换，**不识别 `field_expression`**。形如
  ```c
  shell_config_t *get_shell_cfg() { return g_space.shell_conf; }  // 全局字段，{0} 初始化为 NULL
  shell_cfg = get_shell_cfg();
  shell_cfg->detect_time = time;                                  // 未判空即解引用
  ```
  的 getter 被判定为"非空"，调用方的未判空解引用被静默丢弃。
- **修复**：`exprReturnsNullable` 改为保守（fail-open）——`field_expression`/`subscript_expression`/指针/一元/条件/二元等**可能产出指针的表达式一律视为可能为空**；只有明确非指针的字面量（数字/字符/`true`/`false`/`sizeof`）才判为非空。未知返回表达式不再假设非空。
- **回归**：`TestNullDeref_GlobalFieldReturnIsNullable`（planner）+ 基准 `ND-07`（`p5_null_flow.c:80`，getter 返回全局字段）。

### 备注（GLM 报告的其余根因，已评估）

- 根因 #1（"过滤器对未知空值性默认非空"）是对机制的过度简化——实际是 `computeRetNullable` 的定点分析（不止 function_summary），缺口具体在 `exprReturnsNullable` 漏了 `field_expression`，已按上述修复。
- 根因 #3（`NO_HCFI` 宏前缀导致 `functions.return_type` 存成宏名、丢失 `*`）：是索引元数据缺陷，已在 [Unreleased] 一并修复（`extractFunction` 从 ERROR 节点恢复真实类型 + 追加指针限定符）。
- 根因 #4（`variables` 表为空）：null-deref 过滤链用流分析而非 variables 表；`variables` 表是遗留死表，已在 [Unreleased] 闭环为"非缺陷"。

## [0.7.1] - 2026-09-16

> 0.7.1 定位：召回修复。v0.7.0 打磨时经外部检视发现一批**逻辑上可证明会漏报**的缺陷（Issue #95）——此前基准 118/118 全绿，但这些形状一直漏报。本轮逐条修复并锁进基准，同时把 AI 研判的"拿不准就丢"收紧为"先读源码再丢"。

### 漏报修复（detector / graph / planner / db）

- **memory-leak / resource-leak 的 return-to-caller 改为路径敏感**：`if (err) return p;`（错误路径把指针交给调用方）不再把正常路径从不 free 的泄漏吞掉。返回指针的行并入 `hasLostResource` 的 avoid 集，取代函数级 `isReturned` 布尔。
- **括号错误返回识别**：`if (fd < 0) return (fd);` 的括号形态现被 `isErrorReturn` / `returnReturnsVar` 正确识别为错误出口，不再误判所有权转移。
- **两个收敛 filter 改为 alloc-site 粒度**：`ReleaseFilter` 读 release 事件的 `alloc_line`，只杀被释放的那个 site——`p=malloc(); p=malloc(); free(p)` 的第一块泄漏不再被 (函数,变量) 粗粒度吞掉；`OwnershipTransferFilter` 只在转移行 == 候选行时才 drop。
- **`CallReachFilter` fail-open**：函数无 graph node（构建失败/增量索引过期）时保留候选，不再误标"不可达"。
- **resource-leak 白名单补 `mmap`/`munmap`**：映射泄漏此前因 "open"/"create" 子串不命中而漏报。
- **finding UPSERT key 加入 `variable`**：同 (scan, rule, file, line, function) 的不同变量现在是两条 finding，不再后者覆盖前者（含索引迁移与 `distinctFindingLocations` 同步）。
- **`SafeFunctionFilter` 不再按变量名/函数名巧合匹配**：signal-handler/dangerous-function 的 variable 字段就是被调用函数名，与安全名单同名（如 `strncpy`）曾整条误杀；且一个**与 libc 安全 API 同名的用户函数**（如自实现的 `strncpy`）也不再被当成安全函数整函数豁免——只有 `IsSafeFunction(APIName)`（被调 API）与 `IsSafeWrapper(FunctionName)`（本项目 curated 包装）两个信号。
- **`NonNullableFilter` 的 non-nullable 数组按函数作用域收集**：一个函数里的局部数组 `char buf[16]` 不再把另一个函数里同名**指针** `buf` 误判为非空——那是 null-deref 的静默漏报（P5）。
- **category 过滤静默丢弃加告警**：detector 发的事件 category 与 registry `spec.Categories` 漂移导致"整类型种子全丢"时，现在会在 scan log 打 warning（此前表现为"0 candidate"且无任何解释）（P2）。

### AI 研判规则：拿不准先读源码（召回侧，二元裁决保持）

- 二元 `confirmed`/`dismissed` 不变；但 **"拿不准"不再直接 dismissed**：先按 ≤5 次源码读取（预算单位从"文件数"改为"读取轮次"，由 `TURNS_PER_TYPE_ESTIMATE` 推导）研判，仍无法判定才 dismissed，且 dismissed 理由必须**引用具体证据**（guard/safe-call/contract 行，或读过的 `file:line-range`）——一句"insufficient context"就是没研判的破绽。
- 超大函数不再弃疗：`## Code Context` 恒为 ±8 行小窗口，复杂函数恰是应仔细分析之处，读 `Hint` 指向的具体行（free/guard/return/source）而非整函数粘贴。
- `F6` 读源审计扩成双向：除 confirmed 过度读源，还抓"dismissed 但零读源"的未研判即弃。

### 基准（Phase 12，+5 用例）

- `ML-03`（错误路径 return p）、`ML-04`（覆盖指针丢分配）、`RL-15`（括号错误返回）、`RL-16`（mmap 泄漏）、`SH-06`（处理器内 strncpy 变量名巧合），全部 `expect: finding`，锁定上述修复。配套确定性单测 `TestResourceLeak_ParenthesizedErrorReturnIsLeak`、`TestSafeFunctionFilter_VariableNameNotDropped`、`TestNullDeref_NonNullableScopedToFunction`（fixture `tc115_non_nullable_scope.c`）。

### 已评估、未改（记录结论，供后续追溯）

- **P1（dereference.go 的 bounds 抑制）**：`NonZeroAt` 是保守的 must-analysis——只在正向守卫（`x != NULL`/`x > 0`/`x`）或早退守卫（`x == NULL → return`）下判定非零，且任一"可能为 0"的重赋值都会杀死该事实。方向是**欠近似**（只会漏判非零 → 误报，不会漏报）。唯一一处窄过近似是"重赋值守卫"`if (x==0) x=1;` 不检查 else 分支，但该形态人为构造、现实罕见，故不改。
- **P4（injection ConvergeKey 合并）**：key 为 `FileID:FunctionName:Category:VariableName`；报告举例 `sprintf`(sql_injection) vs `system`(command_injection) 是**不同 category，本就不合并**。同 category 同变量的两个 sink（如 `system` + `popen` 同 buffer）确会合并，但那是"同一被污染变量流入命令执行"的同一根因，合并是合理收敛，不改。

## [0.7.0] - 2026-09-14

> 0.7.0 定位：彻底消除宏误报死循环——面向用户的出口只保留 confirmed，AI 裁决改为**二元**（confirmed / dismissed），宏上下文候选一律交 AI 研判、机器不再提前 auto-confirm。

### 破坏性变更：AI 裁决二元化 + 输出契约（result.sarif / result.xlsx / report.md / findings/ 只含 confirmed）

- **AI 裁决取消 `suspected` 第三态**：AI 只有 `confirmed`（可证缺陷）与 `dismissed`（其余一切，含"拿不准"）两个出口。拿不准 = 直接丢弃（dismissed，带 reasoning 落 DB），**不再转存 suspected.sarif、不再让人二次确认**。
- 面向用户的出口（`result.sarif`、`result.xlsx`、`report.md`、`findings/`）一律只写 `confirmed`；`summary.actionable_total` = `confirmed_total`，`summary` 不再有 `suspected_total`。
- 语义：精度优先于召回。AI 证明不了的问题就不是问题；误判为 dismissed 而漏掉一个"真实但不可证"的缺陷是可接受的，误判为 confirmed 的假阳性不可接受。
- **残留尾巴一并清除**：`--fail-on suspected` CI 门移除（只保留 `--fail-on confirmed`）；`--review`/`--review-json` 不再接受 `suspected-kept`（只 `confirmed|dismissed`）；遗留 DB 里的 `suspected`/`suspected-kept` 行在读取时统一按 `dismissed` 解释。

### 功能：宏上下文检测（MacroContext）——治本宏误报

- 规划器为每个候选计算 `MacroContext` 信号：报错行及其 ±8 行上下文里出现函数式宏调用（ALL_CAPS 约定 + 配置/内置已知宏名，如 `DBM_CHECK_RET`、`DBM_TAILQ_FIRST`、`list_for_each_entry`）。
- `splitBySuspicion` auto-confirm 闸门：`suspicion=confirmed` 但 `MacroContext=true` 的候选**不再机器直接确认**，转交 AI 研判——杜绝「`DBM_CHECK_RET(ctrl==NULL,FALSE)` 判空宏定义在扫描范围外导致 null-deref 被 auto-confirm」这类误报。
- `_index.md` 的 `Hint` 列新增 `macro-context` 标记，供 AI 识别并强制核对宏语义。

### AI 研判规则更新

- `agent-body.md` / `command-instructions.md` / DSH preset / MCP 工具 / 22 个 skill：裁决改为二元 `confirmed`/`dismissed`；新增「宏上下文候选必须打开 Code Context 核对宏语义后才能 confirmed，判空/迭代/访问宏 → dismissed，宏定义不可见且契约不明 → dismissed，绝不 confirmed」的精度规则。

### 功能：漏洞类型开关（`[disabled_types]`）

新增 `secguard.toml [disabled_types] types = [...]`，在**扫描源头**关闭整类漏洞类型。关闭的类型在收敛规划（plan）阶段就不运行，**不产出任何 candidate**——AI Agent 的 skill 拿不到、也就自动被过滤，同时省下该类型收敛/研判的端到端耗时。用于告警过多、误报甄别成本高、或拖慢扫描速度的类型（如 `path-traversal`、`divide-by-zero`）。被关闭类型不会出现在 `candidates_by_type`/`seeds_by_type`/`result.sarif`/`result.xlsx`，也不会被 `status --per-type` 误报为 `unknown`；未知类型名忽略并告警。`secguard config` / `--example` / `--help` 同步更新。

## [0.6.3] - 2026-09-14

> 0.6.3 定位：可靠性与误报问题收敛。

### 功能：secguard.toml [exclude] 排除目录

新增 `[exclude] paths` 配置项，在**建立索引阶段**整棵剪枝指定目录（相对路径相对于「扫描目标」`<path>` 解析，也支持绝对路径），用于屏蔽特定目录（如 `./svc/src/bak/`）。与按目录**基名**匹配的 `--exclude` 互补——`paths` 按完整路径前缀匹配，可精确排除某个同名目录而不影响其他同名目录。支持通过 `secguard config` / `secguard config --example` 查看生效配置与示例。

### 可靠性修复：持久化卡死（`secguard report --write-json`）

opencode-nga 并发子代理写盘时，`--write-json` 批处理在单个**延迟事务**里逐行写，每行独立等待 `busy_timeout`(10s) × 4 次重试，锁竞争下单行最坏 ~40s、整批再乘以行数，把一次本该秒级的持久化放大成分钟级甚至更久的"卡住不动"。改为 **`BEGIN IMMEDIATE`**：写锁在事务开始时一次性获取，要么快速串行、要么在单个 `busy_timeout` 后干净地报 `database is locked` 快速失败；并给 `secguard_report` MCP 工具的子进程调用加上超时兜底（写 60s / audit 120s），彻底消除"无反馈地长时间挂起"。

## [0.6.2] - 2026-09-13

### 功能：AI Agent Market 插件打包

新增插件打包能力，与统一安装包并存：聚合包 `secguard-clang-plugins-<v>.zip` 内含 4 个逐平台 zip（opencode / opencode-nga / claude-code / claude-cac），每个插件自包含 22 skills、`bin/secguard` shim、5 个 OS×架构二进制；`check-extension-consistency.py` 新增 `check_plugin_packaging` 完整性守卫。

### 功能：新增检测类型的统一标准 + 两个范例

类型清单原本散在 3 处（registry / CLI / skill 目录）+ schema 枚举共 4 处，无机器校验。现由 `ADDING_A_VULN_TYPE.md`（6 步清单）+ `SKILL_TEMPLATE.md` + 守卫测试（`TestVulnTypeSkillConsistency` / `TestSeedEventTypesInSchema`）锁住一致性。按标准落地 `signal-handler`（CWE-479）与 `dangerous-function`（CWE-676，支持 `secguard.toml [banned_functions]` 扩展）。

### 精准度修复（误报 / 漏报收敛）

- **resource-leak 错误路径泄漏**：与 memory-leak 判据对齐——成功路径释放、错误路径泄漏是 confirmed（非 suspected）；`connect()` 不再被当作资源获取者。
- **hardcoded-secret**：placeholder / 测试口令此前被 `DefaultSuspicion=confirmed` auto-confirm、绕过 AI。现按证据强度分流（值可证 vs 仅名字命中），弱证据交 AI 复核，零漏报。
- **skill 类别/API 与检测器对齐**：机器化比对修正 deadlock（`pthread_mutex_timedlock` 漏报）、crypto-misuse（僵尸类别名）、race-condition（类别名 + 事件属性）。
- **null-deref malloc 无判空**：`q = malloc(); return *q;` 不再降级为 suspected（allocator 本质上必然可能返回 NULL），保持 confirmed。
- **uninit iterator 宏实参**：`SLL_SCAN(list, idx, UINT32)` 的迭代子不再误判 use-before-init。
- **memory/resource-leak 覆盖写**：收集器 `map[string]int` → `map[string][]int`，覆盖写丢失分配不再被吞（`p = malloc(); p = malloc(); return;` 现报 2 条；`realloc` 排除）。
- **20 个 skill 对齐模板**：`check-extension-consistency.py` 从“能加载”升级为“必须符合模板”。

### 功能：22 个 skill 补齐 Severity Matrix

`metadata.severity` 是类型默认值、非上限。新增正交的 `status × severity` 判定矩阵（confirmed/suspected/dismissed 与 low/medium/high/critical 独立），suspected 最多比其 confirmed 孪生降一档。14 个缺失 + 8 个浅薄的矩阵全部补齐，`agent-body.md` 新增 Severity selection 规则。

### 功能：result.sarif 优化（Issue#88）

- **severity 进入 SARIF**：level 由 severity×status 决定——confirmed critical/high→error、suspected 封顶 warning、low→note，不再“非 confirmed 一律 warning”。
- **自解释 message**：`[high · confirmed] null-deref on 'p' in f at src/a.c:13 — …`，带变量名/函数/文件:行。
- **结构化 properties**：每条稳定携带 severity/status/confidence/vuln_type/variable。
- **`findings.variable` 落库**：新增列 + 幂等迁移，agent/MCP 契约与 auto-confirm 全链路接入，解决“变量名只在 candidate 阶段有、verdict 阶段丢”。

### 功能：result.xlsx 优化

新增人工确认四列——确认状态（默认「未确认」，下拉「已确认」）、确认者、确认备注、确认时间——置于 AI 判定之后；数据行高固定 25pt，避免代码上下文撑高行。

## [0.6.1] - 2026-09-09

### 误报修复（出参回写：uninit / null-deref）

两个在生产上连续多轮误报的出参回写场景，本轮定位到根因并修复；同时修掉了修法本身引入的一个新漏报，并清掉了首轮修法留下的两处不一致。

- **uninit：子函数经栈变量地址回写仍报"未初始化"**。`computeParamWriteStates` 正确地把 `load_unsigned` 判为"只在成功路径写 `*n`"（`ParamConditionalWrites`：`if (len < 1) return 0;` 这条早返回路径不写），而调用方 `pos += load_unsigned(in + pos, len - pos, &n_state)` 不检查返回值，旧逻辑因此保留"潜在 uninit"——分析器没错，但这正是持续误报的来源。现在**无 caller 侧 guard 时按出参回写惯例信任**（`n_state`/`n_lpdfa`/`len_u` 三个候选全部消失）；**有 guard 时仍以 guard 之后为初始化点**，`if (rc != 0) return x;` 这类"错误分支内使用"（TC16）继续上报。这是一个**有意的漏报权衡**，由 `TestUninit_OutputParamUnguarded` 钉住。
- **null-deref：`(shm_handle)&prfs_list` 型实参未识别为取地址**。tree-sitter-c **没有 typedef 表**：`(T)&x`（T 为裸标识符）一律解析成位与 `binary_expression`，没有 `pointer_expression` 子节点，于是这个"取地址"对旧识别不可见，调用方 `prfs_list = NULL` 定下的确定 NULL 一路存活到 `if (result == OK)` 里的解引用，产出 **auto-confirmed** 的 CWE-476 误报（auto-confirmed 不需要 AI 研判，正是最误导的一类）。取地址识别下沉为 `parser.Node.AddressTakenTarget`，覆盖 `&x` / `&(x)` / `(T *)&x` / `(T)&x` 及其 cast 包装。
- **顺带修复（第二处修法引入的新漏报）：`(A) & x` 位与被误判为取地址**。两种写法的 AST **完全相同**，语法上不可区分——**即使 typedef 就在同一个文件里也一样**（`(handle_t)&x` 与 `(flags) & mask` 同为 `binary_expression`）。仅凭"左操作数像类型"就接受，会把 `sink((flags) & mask)` 读成 `&mask`，静默吞掉 `mask` 的真实未初始化读取。新增 `parser.Node.AddressTakenTargetScoped(isValue)`：用**形参名 + 局部声明符名**构成作用域判别器区分类型名与值名（`parser.FunctionBoundNames`）；只收集 declarator、绝不收集类型名（实测 `typedef` 解析为 `type_definition`、声明里的 typedef 名解析为 `type_identifier`），因此不会把真取地址判成位与、让上面的 null-deref 误报复发。
- **同一判别器接入 planner（消除首轮遗留的不一致）**：`null_flow.addrTakenVar`（null-deref 流水线）与 `filter_uninit_flow.hasOutputParamWrite` 此前仍用宽松识别，于是 `p = NULL; f((flags) & p); *p` 这种写法在 null-deref 侧会被吞掉（漏报）。现在两者共用同一个作用域判别器（planner 从函数体 AST 现算，不依赖未落库的 `variables` 表），漏报消除；`flowAnalyzer` 按函数缓存判别器，热路径不重复遍历 AST。
- **修复 struct 部分初始化的 guard 识别缺口（真实误报）**：struct 路径原先只认"调用出现在 if/while 条件里"这一种 guard（`callInBranchCondition`），因此调用方把返回值存进变量再判错误的形态（`pos += load_s(&d); if (pos == 0) return;`）——scalar 路径早已由 `outputParamGuardLine` 识别——会被误报为 `struct_partial_uninit`。现在 struct 路径复用同一个 guard 识别；**无 guard 的形态仍然上报**（tc88 的 `bad_msg` 是真实的失败路径未初始化，必须保留），即只修误报、不放松检测。
- **测试**：两个生产场景的**逐字复现**回归测试、位与守卫测试、struct guard 回归 + "无 guard 仍上报"对照测试、null-deref 位与回归 + "cast 取地址仍生效"方向性守卫，以及 parser 级判别器测试（含"类型名绝不能被收集为绑定名"）。新增测试均已用"中性化修复后必须失败"验证过是真回归、不是事后补测。全量 `go test ./...`、`nosqlite` 子集、115 个 fixture 语料（candidates 逐类型数量不变，零波及）均通过。

### 基准工具链（可自动复现 + 校验口径修正）

`examples/c-vuln-benchmark` 此前无法自动复现：`expected-results.json` 的 `_validator` 指向 `scripts/validate-benchmark.py`，而该文件**并不存在**；文档写的校验口径也站不住。

- **补上 validator**（纯标准库、无依赖），并把口径从「按 (文件, 行) 交叉比对」修正为 **(漏洞类型, 文件, 行 ± 容差)**，默认 ±3 且打印命中偏移。两处放宽都是实测踩出来的：① SecGuard 报的是 **sink/调用行**，而部分用例标签写的是**函数定义行/格式化行**（RL-13 标 153 / 实报 155、RL-14 标 163 / 实报 165、TP-02 标 49 / 实报 50）——纯相等比对会把**已经检出**的算成漏报；② 同一行可能承载多种漏洞（P10-02 是 path-traversal 的 `no_finding`，该行 SecGuard 报 unchecked-return，正确且与该用例无关）——因此按类型比对，命中但类型不同的只作 info。
- **`concurrency.lock` → `race-condition`**：该标签的两个用例分别是「加锁保护不该报」(P2-02) 与 TOCTOU (P3-02)，SecGuard 报的是 CWE-362；`deadlock` (CWE-667) 有独立的 detector 标签。映射与理由写在脚本 `DETECTOR_TO_TYPE` 的注释里。
- **`--selftest`**：自校验比对逻辑（精确 / 容差内 / 超容差 / 误报 / 跨类型 / known-gap / 无标签用例），并断言 ground truth 里**每个 detector 标签都已映射**——新增标签会直接让 selftest 失败，而不是被静默算成未映射。
- **判定来源**是 verdict 阶段 `result.sarif`（只含 confirmed+suspected）；被 AI `dismissed` 的不算误报，这正是本基准的意图。退出码 `0` 全通过 / `1` 有误报或漏报 / `2` 找不到 SARIF；`--allow-fn` 只豁免漏报，**不**豁免误报。
- **文档同步**：`benchmark.md`「运行方式」改成可照抄的命令（原先写死的 `sarif.sarif` 文件名不存在，实际是 `result.sarif`），补上口径说明与「答案文件不能进扫描上下文」的告警；`expected-results.json` 的 `_description` 更正了过期的 known-gap 说明（RL-10~RL-12 自 0.6.0 起已检出，标记保留作回归目标）。

**实跑结果（0.6.1 发布产物在基准上的真实分）**：91/91 用例 PASS；expect-finding 召回 **54/54**；`no_finding` 误报 **0/37**；命中偏移 `+0×51 / +1×1 / +2×2`（即 3 个用例是标签行号口径差，全部已检出）。

### 指令理顺（`finalize` 语义自相矛盾）

`agent-body.md` 原文是 "pass `finalize: false` on every write chunk **except the LAST one**（on the last one let the orchestrator's single `report --audit` do the render）"——既说最后一块要开、又说由 orchestrator 渲染，自相矛盾；OpenCode 的 `secguard_report` 工具描述同样写着 "except the last"，会话里的 agent 为此多花了一轮推理去确认。现统一为：**每一块都 `finalize: false`，包括最后一块**，渲染一律由 orchestrator 收尾的那一次 `report --audit` 完成（shell-only 宿主的 `--write-json` 本来就不渲染）。

### 缺陷修复（null-deref guard 名不匹配 + 证据文案自相矛盾）

基准项目全流程会话（OpenCode + `examples/c-vuln-benchmark`）暴露两个缺陷：

- **`if (arr[i])` / `if (p->f)` 这类复合左值的 guard 完全不生效**。`extractGuardedVariable` 的 truth-check 分支取的是**第一个 identifier**，于是 `if (packet_queue[i])` 被记成守卫 `packet_queue`；而解引用与 null 来源两侧记的都是完整路径 `packet_queue[i]`，`GuardFilter` 又按名字**精确相等**匹配 → 永远匹配不上 → 每个被守卫的下标/成员访问都白漏一个候选（实测该基准 `network.c:85`，AI 只能人工 dismissed）。现在 truth-check 分支改为用 AST 取**被守卫表达式的完整左值路径**（`arr[i]` / `p->f` / `a[i]->f` / `a[i][j]`）；顺带纠正一个反向不健全点：`if (*pp)` 守卫的是**指针指向的值**，把它记成"`pp` 非空"会错误压制真实的空指针缺陷，现判为不产生 guard。
- **证据文案自相矛盾**。循环回边带来的 null 来源在文本上**位于**解引用之后，而 `nullable_source` 文案无条件写成 `at line 87 before the dereference at line 85`，分类器只能花推理轮次去判断"这提示本身是不是坏了"。现在区分：来源确实在前保持原文案；来源在后则写明 *"reaches the dereference at line N only through a loop back-edge (the assignment textually follows the use)"*。

实测影响：115 个 fixture 语料 candidates **逐类型零变化**；基准 24 个文件 **恰好 −1**（就是那个误报），无附带变化。

### 指令理顺（分类输入范围 + 源码读取预算）

会话同时显示两处指令歧义会让 agent 走偏：

- **明确分类输入范围**：只能从候选证据 + 扫描目标自身的源码判定；**禁止**去读恰好躺在目标旁边的"答案"文件（`expected-results.json` / `benchmark.md` / `assignment-baseline.json` / 上一轮会话日志 / `docs/` 评审）。该会话的 agent 明确考虑过读 benchmark 的 ground truth（自问"这算不算作弊"）才没读——不能靠运气。已写入 `command-instructions.md` 与 `agent-body.md`。
- **源码读取预算说清楚**：原"≤5 files per type"没定义**跨类型是否重复计数**、也没说**候选跨超过 5 个文件时怎么办**，agent 于是读了全部 24 个源文件（自述"instructions say ≤5 files per type"之后照样超了）。现在写明：预算是"每类型 ≤5 个**尚未读过**的新文件"，已读过的文件对后续类型免费；按 file:line 读（offset/limit）而不是整文件；类型候选跨超 5 个文件时改读候选自带的 `## Code Context`；仍判不了就标 `suspected`，不得扩大读取。

### 稳定性（findings 落库：`--write-json` 契约容错 + 可执行报错）

生产实测反馈：扫描收尾落库阶段整批报错
`failed to parse --write-json array: json: cannot unmarshal object into Go value of type []cli.findingInput`，
**该类型的所有判定（含逐条 dismissed 理由）全部丢失**，只能从头重写。

根因是"规范正确但恢复能力为零"：

- 判定文件契约是**裸 JSON 数组**，`agent-body.md` 原本就明确禁止 `{"findings":[...]}` 信封——但 orchestrator 在**上下文压缩**后丢失了该规范，按信封落了盘。
- CLI 只接受数组；失败信息是 Go 的类型错误（对 agent 不可执行），且 `secguard report --help` 完全不写 payload schema——日志显示 agent 正是去查 `--help` 而查不到，只能去读 CLI 源码。

修复（纵深防御，三层一起补）：

- **CLI 宽容接受三种形态**：裸数组（契约）、单个 finding 对象、`{"scan_id":...,"findings":[...]}` 信封。信封里的 `scan_id` 在未传 `--scan-id` 时生效，并走与 `--scan-id` **完全相同**的校验（未知 scan_id 仍整批拒绝），因此宽容不会造成"静默挂到错 scan"。`findings` 为 `null`/`[]` 仍按信封处理（不会退化成一条全空 finding）。
- **解析失败即可执行报错**：说明期望形态 + 一行完整示例 + 另两种可接受形态，agent 无需读源码即可自纠。
- **`secguard report --help` 补 payload schema**（键名 + 示例 + 幂等语义），让 agent 能自助。
- 指令同步：`agent-body.md` / `command-instructions.md` 仍以裸数组为契约，同时说明 CLI 也接受另两种形态，避免 agent 因看到容错而随意混用。
- 测试：`parseWriteJSONInput` 形态表驱动单测（裸数组 / 信封 / 单对象 / `findings:null` / 空数组 / 空白填充 / 空输入 / 截断 / 标量 / findings 非数组），端到端"信封 scan_id 生效 + 未知即拒"，以及解析错误信息可执行性断言。

### 报告增强（本轮扫描规模 + 全轮汇总）

此前 verdict 阶段 `report.md`（`report --audit` 覆写后的那份）只有 confirmed/suspected/dismissed 计数：覆写时丢掉了 `scan` 阶段写进去的扫描规模（文件/函数数），也不带 Scan ID；`audit-report.md` 同样没有规模口径；控制台/TUI 只能看到 `audits` 数组的每类型 confirmed/suspected，**没有全轮汇总**。

- **新增共享渲染器 `report.ScanOverview`**（`sgre/internal/report/overview.go`）：扫描规模 + 汇总只在这一处定义，`report.md`、`audit-report.md`、CLI 的 `summary` 三处共用，数字不可能互相打架。未知值（老 scan 无 `scan_runs` 行）渲染为 `n/a`/省略，**不打印成 0**（0 会被读成"这个库没有文件"）。
- **verdict 阶段 `report.md`**：新增 `## Scan Overview`（Scan ID / Target / 扫描时间 / 自动分析耗时 / AI 研判耗时 / 规模 N 文件·M 函数·L 行 / 漏洞类型数）与 `## Result Summary`（一句话结论 + 漏斗 + 严重度分布）：
  - 一句话结论形如 `This scan reported 7 actionable issues: 5 confirmed, 2 suspected. Of the confirmed ones, 3 auto-confirmed by the pipeline (no AI review) and 2 classified by the AI.`
  - 漏斗：Files scanned / Functions scanned / Functions in index / Lines of code / Raw evidence seeds / Converged candidates / Confirmed findings（拆成 auto-confirmed + AI confirmed）/ Suspected / Dismissed / Actionable / 未落库候选（>0 才出现）。
  - `### Findings by Severity`：确认/疑似按 critical→high→medium→low→info 分布 + 合计。
  - `## Findings by Skill` 增加 `TOTAL` 行。
  - 关键指标由 `findings` **重算**（而不是信调用方传入的数），报告里"确认 5 个"永远不会和下表的清单矛盾。
- **candidate 阶段 `report.md`**：同样的 `## Scan Overview` + `## Result Summary`（收敛候选 / auto-confirm / 待 AI 研判 / 有候选的类型数）。`IndexSummary` 新增 `lines_of_code` / `target_path` / `seed_count` / `auto_confirmed` / `started_at` / `duration_ms` / `types_scanned`；`indexer.IndexResult` 新增 `LinesOfCode`（索引时顺带累加，不额外查库）；`db.FunctionStore` 新增 `CountFunctions`（报告头只要规模数字，不必加载上千行函数）。
- **`audit-report.md`**：开头与 `report.md` 同构的 `## Scan Overview` + 一句话结论（不再重复 `## AI Value Summary` 的漏斗，避免同一份数字出现两次）。Scan ID 现在也出现在这里（此前只有一行裸 ID）。
- **`report --audit` JSON 新增 `summary`**（TUI/控制台的全轮汇总来源）：`headline`、`scale`、`files_indexed`、`functions_indexed`、`lines_of_code`、`raw_seeds`、`converged_candidates`、`auto_confirmed`、`ai_confirmed`、`confirmed_total`、`suspected_total`、`dismissed_total`、`actionable_total`、`unclassified_candidates`、`types_scanned`、`types_with_findings`、`automated_analysis_ms`、`ai_classification_ms`、`severity_breakdown`。`confirmed_total` 已含 auto-confirmed，`actionable_total = confirmed_total + suspected_total`。
- **编排/Agent 指令**：最终报告的摘要段改为**强制、独立成段**的 `本轮扫描发现 <A> 个问题：确认 <X> 个，疑似 <Y> 个。其中 <X1> 个由流水线自动确认（无需 AI 研判）、<X2> 个由 AI 研判确认；已排除误报 <D> 个。`，数字**只**允许取自 `summary`（禁止自行相加 `audits`、禁止用 `ls findings/` 反推）；总览表增加 `合计` 行；报告头规模补 `行` 数。同步更新 `extension/deepseek-harness/agent.cordis.yml`（DSH preset 的输出格式是手写副本，不是 `{{include}}`）与 `extension/shared/agent-body.md`（子代理只报自己负责类型的数，全轮汇总归编排器）。
- **控制台**：`secguard scan` 的 stderr 摘要补 `Lines Of Code`；OpenCode 的 `secguard_scan` 工具摘要（TUI 里的那份）开头补一行规模汇总 `此轮扫描规模：N files / M functions / L lines；收敛候选 K 个（其中 A 个已由流水线自动确认…）`，并新增 `Auto-confirmed` / `Lines of Code` 行与 `lines_of_code`/`auto_confirmed_count` 返回字段。
- `docs/output-protocol.md` 同步 `report.md` / `audit-report.md` 的新契约，并新增 `report --audit` JSON `summary` 的字段表。

### 稳定性（扫描阶段）

- **修复两个数据库问题**：`plan`/`report`/`status`/`metrics`/`db`/`query` 现在从 cwd 向上查找项目 DB（`.codeagent/secguard-clang/.sgre/sgre.db`），不再在 `scans/<id>/` 下铸出第二个空 DB；编排指令移除 "cd 进 scan 目录" 的恢复建议。
- **检测器降级 + 上报**：单个检测器 panic/报错不再让整轮扫描失败；失败以 `detector_errors` 上报（与 plan 阶段 `plan_errors` 对称），扫描摘要新增 `seeds_by_type` 区分"0 种子"与"种子被过滤到 0"。
- **耗时口径澄清**：`duration_scope` 改为 `automated-analysis`（索引+建图+检测+收敛+auto-confirm），不含 AI 研判；报告措辞区分自动分析 / AI 研判 / 端到端，并要求编排器**实测** AI 研判耗时；新增 `scan_runs.ai_duration_ms` 持久化（`report --audit --ai-duration-ms <ms>` 写入，`secguard metrics` 可查）。

### 漏报修复（divide-by-zero 确定性自动确认）

- **确定性除零提前 auto-confirm**：字面量 `x / 0`、零值常量符号 `x / ZERO`（`#define ZERO 0` / `const int ZERO = 0` / `enum { ZERO = 0 }`）此前被标成 suspected 交给 AI，现由检测器标 `definitely_zero`、RangeFilter 直接升级为 confirmed（与已有的 `d = 0; x / d` 区间确认、config-field/global 确认并列）；只有真正"可能为零"的 divisor 才留给 AI 研判。
- **参数零传播（semantic graph）**：divisor 是函数**参数**时，通过调用图 + 位置实参追溯直接调用方——有调用方传字面量 `0` → confirmed；所有直接调用方都传非零常量 → dismissed；其余（传变量/无调用方）→ suspected。覆盖 `idm_get_worker_num()` 式跨函数 divisor 的调用侧常量。

### 漏报修复（6 类零候选盲区）

- **integer-overflow**：新增 `calloc(n, sizeof(T))`、`calloc(n, CONST)`、嵌套乘积 `malloc(a*b*c)`、单层赋值 `int t=n*m; malloc(t)`、包装分配器（`xmalloc` 等）；并排除 `sizeof(char)==1` 与 `*1`（不会溢出）。
- **hardcoded-secret**：扫描纯数据 `.c` 文件（零函数）；Shannon 熵识别高熵密钥；URL 凭据（`scheme://user:pass@host`）；结构体指定初始化器 `.password = "..."`；文件级全局正确归属（entityID=0，call-reach 恒可达）；名字正则补词边界与常见字段。
- **sizeof-misuse**：typedef 指针参数/局部变量、文件级指针。
- **out-of-bounds**：文件级/`#define` 宏尺寸数组的常量越界读。
- **race-condition**：`pthread_create(..., &worker, ...)` 取地址线程函数；rwlock/spinlock/C11 mtx 锁识别（精度）；跨文件 `extern` 全局变量（含头文件）。

### 漏报修复（resource-leak 三个设计缺陷）

- **缺陷 1（错误路径 `return fd` 不再误判所有权转移）**：`int fd = open(...); if (fd < 0)
  return fd; ... return 0;`（忘 close）此前双层漏报——detector 的 `isReturnedToCaller`
  把失败路径的 `return fd` 当转移发 `RESOURCE_RELEASE`，graph 层的 `OwnershipBuilder`
  又对同一个 `return fd` 建 `OWNERSHIP_TRANSFER` 边。现 detector 用
  `hasNonFailureReturn`（只认「非失败路径」的 return），graph 层用 `isErrorReturn`
  （`if (fd < 0) return fd` 这类错误返回不建转移边）。
- **缺陷 2（fd 工厂白名单补 dup/pipe/mkstemp）**：`dup`/`dup2`/`dup3`/`pipe`/`pipe2`
  用精确/`_dup`/`_pipe` 后缀匹配（避免 duplicate/pipeline 误匹配），`mkstemp`/`mkostemp`
  等加入子串白名单。
- **缺陷 3（out-param 型 acquirer）**：`sqlite3_open(path, &db)`、`fopen_s(&f, ...)`、
  `RegCreateKeyEx(..., &hKey)` 这类把句柄写进出参的工厂，此前完全不识别；现
  `findAcquires` 对精确白名单 `outParamAcquirers` 扫描其 `&arg`。
- 新增 tc92（error-return fd / dup / sqlite3_open）fixture + 三个回归测试。

### 汇总顺畅性（消除 orchestrator 对账困惑）

- `secguard scan` 输出的 `candidates_by_type` 改用 `distinctFindingLocations`（按
  `file:line:function` 位置去重），与 `scan_stats.final_count` / `status --per-type`
  的 `candidate_count` 同口径；此前 scan 输出是「变量级」、DB 是「位置级」，orchestrator
  在汇总阶段看到 resource-leak 69 vs 63、uninit 306 vs 288 对不上，又去拼 SQL 对账。
- `command-instructions.md` 明确 `findings/<type>/NNN_*_confirmed.md` 是「auto-confirmed
  （pipeline 机器确认）+ 子代理 confirmed」两类之和，前者不在 `candidates/_index.md`
  里、子代理看不到，所以 findings/ 的 confirmed 数大于子代理报告数是正常的——最终计数
  一律以 `report --audit` 的 `audits` 数组为准，不要 `ls findings/` 反推、不要为这个对账。

### 误报修复（uninit 跨文件 dispatch 包装器输出参数）

- `vsys_get_vsysid_by_vrfindex(vrf, &vsys_id)` 这类「hook/dispatch 包装器」：callee 在一条
  路径直接写 `*vsysid = 0`，另一条路径 `if (hook != NULL) return hook(vrf, vsysid);`
  转发给同签名函数指针。函数指针路径被 summary 当成「未写」，使 callee 被误分类为
  **条件写入**，调用方没 guard 返回值时 `vsys_id` 被误报 use-before-init。现
  `computeParamWriteStates` 把 `return hook(...p...)` 的转发也计为一次写（仅参与
  every-path 可达性，不参与 NULL-guard 判定），dispatch 包装器恢复为「每条路径都写」，
  调用方 `&vsys_id` 后正常使用不再误报；真正的未初始化标量（正向对照）仍照常上报。
- 补 null-deref 跨文件输出参数回归锁定：`n = NULL; crossfile_get(&n); n->f` 已由
  调用点 `&n` 语法级 kill 正确处理（与 callee 是否跨文件无关），新增
  `outparam_cross` / `outparam_cross_null` 目录 fixture + 正/负对照回归测试。

## [0.6.0] - 2026-09-07

### 修复：汇总阶段 `unclassified_candidates` 误报 + 相对路径 DB 查询 ERROR

- `report --write-json` 按 `(scan_id, rule_id, file, line, function)` UPSERT，同一
  file:line:function 的多个候选（如同一行两个资源变量 / 两个未初始化字段）会合并成一个
  finding；而 `scan_stats.final_count` 此前按「变量级」去重，导致 `status --per-type`
  与 `report --audit` 出现虚假的 `written < candidate` 差距（生产实测 24 条：6
  resource-leak + 18 uninit），orchestrator 误判为 context-overflow 并去拼
  `secguard db`/`secguard schema` 原始 SQL 排查。现 `final_count` 改为按
  `(file, line, function)` 位置去重（`distinctFindingLocations`），与 findings 的
  落库口径一致，`status`/`audit` 不再误报。
- `command-instructions.md` 明确：汇总阶段所有 `--db` 一律用绝对路径
  `<scan_dir>/../../.sgre/sgre.db`（相对路径 `.sgre/sgre.db` 在 cwd 非项目根时
  `Exit code 1`），且 `unclassified_candidates` 多为同位置合并、非漏写，不必拼 SQL。

### 吞吐优化（divide-by-zero 确定性确认，减少 AI 研判）

- **配置字段/全局除数提前 auto-confirm**：`x / graph->gran_time`、`x % hdr->elements`、
  `x % g_df_thread_count` 这类「结构体/对象字段链（`->field`/`.field`）或模块全局（`g_`）
  除数」的零不变量在对象构造/全局初始化处确立，使用点无法也无需局部守卫——这是「缺少
  防御性检查」的**真问题**，但 AI 无法跨文件判断初始化语义，逐条研判浪费且无价值。
  `RangeFilter` 现把这类除数确定性升级为 `confirmed`（走 `autoConfirmFindings` 机器落库，
  独立 `auto-confirmed` 状态、进入 result.sarif/findings 供工程师加固），不再交 AI 研判；
  同时区间分析证明「除数必然为 0」（`d = 0; x / d`）也升级为 `confirmed`。裸标识符参数
  （`x / n`，可能外部输入）与复合字段表达式（`x / (p->a - p->b)`）仍保留 `suspected` 交
  AI。显著压缩生产验证中 79 条全 `warning` 的 divide-by-zero 候选流向 AI 的数量、加快扫描。

### 修复：divide-by-zero 子代理写入前耗尽轮次（候选 Hint 全面补齐）

- 生产验证发现 divide-by-zero 的 `Hint` 列恒为 `—`（该类型没有 null/taint/guard 流程
  flag），子代理对 100 个 `suspected` 候选逐个打开 `Evidence` 文件，在写入前耗尽
  `maxTurns`，101 条候选未落库。现 `buildHint` 对 divide-by-zero 输出 `divisor@<shape>`
  （`bare`=裸标识符、`call`=调用、`compound`=复合表达式；`field`/`global` 已 auto-confirm
  不再出现），`divisor@bare` 的候选可从 `Source` 列直接判 `suspected`、无需打开 Evidence
  文件；`agent-body.md`/`command-instructions.md` 同步该规则，消除逐候选 Evidence 打开。
- **同类遗漏一并排查**：除 null-deref/injection/divide-by-zero 外，其余类型的 `Hint` 列
  此前也是 `—`。现 `buildHint` 对**所有**类型补齐通用上下文——`api@<name>`（涉及 API，如
  memory-leak 的 `malloc`、buffer-overflow 的 `memcpy`）与 `cat@<name>`（检测器类别），并
  对 uninit 输出 `certain-uninit`/`maybe-uninit` 确定性分层，避免「分类型逐个踩坑」。
- 排查另发现 `GuardStrength`（`weak-guard` Hint + 排序置信度降权）为**预留未接线**的死
  代码——无任何 detector/filter 设置它，故 `weak-guard` 从不生效。本版保留字段与读取
  分支（未来接「部分防护」判定时启用），暂不新增判定逻辑。

### 漏报修复（resource-leak）

- **epoll/eventfd/signalfd/timerfd/inotify fd 工厂识别**：`epoll_create`、`MESH_EpollCreate`
  等之前既不匹配 `open/socket/accept` 子串也不匹配 `create` 前缀而被漏报，现纳入
  `isResourceAcquirer`。
- **`connect` 不再当资源获取者**：`connect(fd,…)` 返回错误码而非句柄，
  `db_create_sub_connect(...)` 这类「连接建立」包装被误报为幻影 `ret` 资源，现移除
  `connect` 关键字。
- 新增 tc89（rwlock init 后 malloc 失败分支未 destroy）、tc90（socket 后 fcntl 失败分支
  未 close）、tc91（epoll fd 后 db-connect 失败分支未 close）fixture 锁住三类漏报。

### 漏报修复（间接调用可达性 —— static 函数经函数指针表/回调被调用）

- 工程师反馈：`https_dfx_client_registry_init` / `ids_client_start_connect` /
  `drop_mon_db_init` 这类 **static** init/connect 函数，其资源泄漏未被识别。根因是这些
  函数经函数指针表（`g_init_fns[] = { f }`）、`pthread_create(…, thread_fn, …)` 回调等
  **间接调用**，直接调用图没有 CALL 边，`call_reach` 把它们判为「不可达」而 drop——这是
  影响**所有漏洞类型**的系统性漏报。现 call-graph 层识别「函数地址被引用」（`&f`、
  初始化列表、实参、赋值，排除声明/定义与直接调用），为这类函数写一条自环 `ADDR_TAKEN`
  边，`call_reach` 把该边源节点当作入口——地址被引用的 static 函数不再被误判不可达；
  从未被引用的死代码 static 仍照常 drop。新增
  `TestCallReach_AddrTakenStaticIsReachable` 锁住该行为。

### 性能（并发度）

- detector 与 planner 阶段并发度 4 → 8（`registry.go` `maxConcurrent`、
  `pipeline.go` `planConcurrency`），在 8 核以上机器上缩短 graph/detectors/plan 阶段
  墙钟时间。这是确定性安全改动（不改变收敛结果），真正的扫描大头仍需结合
  `secguard metrics` 的 per-phase 数据定位。

## [0.5.9] - 2026-09-04

### 主题：uninit / divide-by-zero 误报收敛 + 分类吞吐优化

### 误报消减（uninit）

- **结构体输出参数 `&s` 三层模型**：`&s` 传给已知初始化器 / 本地 `ParamWrites` /
  `ParamConditionalWrites` + 返回值守卫 一律判为已写；未知 `void*` 填充仍保守。
  消除 `while (dequeue(&msg) == OK)` 这类「子函数填充结构体」的
  `struct_partial_uninit` 误报（新增 `callInBranchCondition` 识别返回值守卫）。
- **函数式宏写入补全**：识别字段 setter 宏 `SET_FIELD(x,0)`（`(s).field = v` /
  `(s)->field = v`）与整结构清零宏，宏写入进入结构体路径（此前只进标量路径）。
- **`strncpy_s`/`strcpy_s`/`memcpy_s` 等 arg-0 目标写函数**加入 dest-writer 白名单，
  消除 `strncpy_s(msg.pool_name, ...)` 的目标被误判为读未初始化。

### 误报消减（divide-by-zero）

- **三元分支感知守卫**：`(d == 0) ? x : a/d`（除式在假分支）与 `d ? a/d : x`
  （真分支）均不再误报；除式在条件里仍保守。

### 分类吞吐（extension）

- chunk 50→200、maxTurns 30→60 + `TURNS_PER_TYPE_ESTIMATE` 6→12（四平台同步），
  减少大类型写回往返、消除 maxturns-exceeded 触发的补救写。
- `secguard_status` MCP 工具新增 `per_type` + `scan_id`，F5/F9 的 DB 二次校验在
  无 Bash 的 OpenCode / OpenCode-NGA 上可执行。

### 检视修正（GLM 5.3 flash 代码检视，稳健性）

- **原子索引**：单文件重建（checksum 更新 + 删旧函数 + 插新函数）包进事务，消除
  崩溃窗口造成的「checksum 已新、函数不全」永久假阴性。
- **fail-closed**：规划器 `ListFiles`、`report --write-json` 的路径解析读失败不再
  静默吞错；`interprocedural.treeFor` / `uninit.collectMacroWrites` 失败补 `Warn`。
- **CFG 一致性**：`while(1)` 与 `for(;;)` 不再伪造退出边（消除 may 分析漏报）；
  do-while 首语句不建节点时回边不错连。
- **buffer-overflow 常量索引**：二次赋值/非字面量赋值使常量证明失败闭合（消除重赋值
  误报）；复合循环条件不再提取无关数字（消除误报）。
- **memory-leak RAII 配对**：同名 static create/destroy 按 `file_id` 配对，不再被
  单值 map 遮蔽。
- **报告写路径**：`--write` 单条与 `--write-json` 共用 status 白名单；无坐标
  auto-confirm 候选回流 AI 复核而非静默丢弃。
- 其他：`InsertEvent` 增加 busy 重试、`walkNode` 加 null 防护、删除死代码
  `agent.WriteFinding`、`status` 辅助事件类型移入 planner 导出。

## [0.5.8] - 2026-09-03

### 主题：顽疾治理 —— 攻克三类长期痛点（type-cast 迭代宏 / memset_s 误报 / 扫描度量）

本版集中治理三类反复出现的顽疾：带**类型强转实参**的遍历宏（`SINGLE_LINKEDLIST_Scan(list, iter, type *)`
这类 SDK 惯用法）因 tree-sitter 解析成 ERROR 节点而被整段丢弃、`memset_s` 清零仍被误报为
struct 部分未初始化、以及扫描性能/收敛/体积长期无度量无法做持续优化。

### 误报消减（null-deref）

- **null-deref**：带类型强转实参的函数式遍历宏（`SINGLE_LINKEDLIST_Scan(list, iter, type *)`）
  因「类型不是合法表达式」被 tree-sitter 解析成 ERROR 节点，原先既不被 CFG 建模、迭代宏 kill 也
  只扫 `call_expression`，导致 `[iterator_macros]` 配置**完全不生效**——宏前的 `NULL` 赋值被误报为
  `certain null-deref` 并自动确认。本轮：CFG 把该 ERROR 节点建模成循环（宏调用头 + 循环体），
  planner 从 ERROR 节点还原「宏名 + 位置实参」并执行迭代实参/树内写实参 kill。
- 关键保障：**不编译也能扫**——宏定义即使位于第三方 `deps/` 且从未被编译/索引，只要在
  `secguard.toml` 里 `[iterator_macros.macros]` 声明了该宏，配置态 kill 即可生效，无需宏定义在场。
  未声明时循环体内解引用会被如实报出（保守，不静默放过）。

### 误报消减（uninit）

- **uninit**：`memset_s`（Annex-K 边界安全 memset）加入 `outputParamInitializers` 白名单——用
  `memset_s(&s, ...)` 清零的整个 struct 不再被误报为 `struct_partial_uninit`。
- **uninit**：候选 Evidence 携带声明/分配行锚点（`declared at line N` / `allocated at line N`），
  分类器在 ±8 Code Context 窗口够不到远处声明时也能定位初始化点，不再盲猜；`heap_uninit` 的
  锚点正确标注为「分配行」而非「声明行」。

### 扫描度量（新增）

- 新增 `scan_runs` 表 + `secguard metrics` 命令：记录每次扫描的分阶段耗时、原始候选→收敛后候选、
  报告/候选证据体积，并派生估算 AI 输入 token 数（bytes÷4，展示时现算、不落库）。
- `secguard scan` stdout 新增 `scan_metrics` 字段；OpenCode agent 新增 `secguard_metrics` 工具，
  Claude Code/DSH 复用 `Bash(secguard *)` 通配，无需额外包装。

## [0.5.7] - 2026-09-02

### 主题：误报收敛（unchecked-return / null-deref / uninit）+ agent 写入效率

本版集中消除三类漏洞的最后一批系统性误报：`unchecked-return` 的赋值内联守卫、
`null-deref` 的三类 guard（退出分支重赋值 / continue·break·goto / 判空谓词函数）、
`uninit` 的三类（sizeof / 无函数宏头文件 / 出参远守卫）；并顺带消除 agent 批量写文件
「先报错再思考」的往返。

### 误报消减（unchecked-return）

- **unchecked-return**：识别赋值内联守卫 `if ((fp = fopen(...)) == NULL) return;`——
  条件内的赋值不再被漏判为「返回值未检查」，消除 fopen/opendir 的 CWE-252 误报。

### 误报消减（null-deref）

- **null-deref**：退出分支上的重赋值不截断 null-guard 作用域——`if (g == NULL) return;`
  之后错误分支里的 `g = NULL; return;` 是死路径上的重赋值，不再使早期守卫提前失效。
- **null-deref**：识别 continue/break/goto 早期退出守卫——`if (p == NULL) { ...; continue; }`
  这类循环内跳出当前迭代的判空守卫不再漏报，其后的解引用不再误报；break/continue 守卫的
  非空作用域限制在所在循环/switch 体内，不扩散到循环之后。
- **null-deref**：判空谓词函数的形参视为已被判空——`is_empty(data)` 内部
  `data == NULL || data->content == NULL || ...` 先判空再解引用，跨过程检测器据此不再把
  调用方 `if (is_empty_string(p)) goto out;` 的调用点误报为对 p 的解引用。

### 误报消减（uninit）

- **uninit**：`sizeof(val)` 不是对变量的读——`uint32_t len = sizeof(val);` 不再把 val
  误报为未初始化；`sizeof(uint32_t)` 与 `sizeof(*((T*)&val))` 纯类型表达式一并覆盖。
- **uninit**：宏写入摘要遍历所有已索引文件——只含宏定义/extern 声明、没有函数定义的
  头文件（如 POOL_FOR）不再被跳过，其写形参签名到达 .c 调用点，POOL_FOR 初始化的
  pool_id 不再误报未初始化。
- **uninit**：出参守卫取消 +2 行距窗口——`rc = fn(&x); ...(≥3行)...; if (rc != 0) return;`
  的守卫现在能被找到，成功路径上的 x 不再误报；同时 planner 在 mustReaching 前检查是否
  存在出参写（&x），存在则降为 suspected 交 AI 复审，不再机器确认（auto-confirm）。

### Agent / 扩展

- **extension**：消除批量写文件「先报错再思考」的往返——落库指引明确 Write 工具对已存在
  文件要求先 Read 再覆盖，`.tmp` JSON 用全新文件名写、报错直接换新名，不再白费一轮
  「查目录/改方案」。

## [0.5.6] - 2026-09-02

### 主题：uninit 误报收敛 + plan 阶段性能

本版两条主线：把 uninit 检测器最后几类系统性误报（函数出参、同名遮蔽、
循环内惰性初始化）消掉；再把 plan 阶段最大的时间瓶颈（injection/path-traversal
各自重算同一套 taint 摘要）与 dismissed.json 的 8MB 只写明细消掉。

### 误报消减（uninit）

- **uninit**：作用域感知变量追踪——同名局部变量在不同块中声明时，事实按
  `name@声明行` 键控，一个块里的出参初始化不再抑制另一个块的使用，也不掩盖真正
  的未初始化使用；修复「函数出参被误报为未初始化」的遮蔽类误报。
- **uninit**：循环内惰性初始化识别——`while (...) { if (g == NULL) { v = ...; g = ...; }
  ... use(v) ... }` 这种首轮必执行的守卫内赋值，跨轮次携带后不再被判为未初始化
  （如 `record_num` 场景）；仅在守卫于循环入口确实满足时抑制，保留真未初始化告警。

### 性能（plan 阶段）

- **planner**：`injection` / `path-traversal` / `format-string` 共享跨过程 taint 摘要
  （returnsParam / retTainted / paramTainted 三个 fixpoint），仿 callReachCache 引入
  `taintSummaryCache`，每个扫描会话只算一次。此前三类型各自重算约 39s，是 plan 阶段
  ~68% 耗时的主因。
- **report**：`dismissed.json` 不再逐候选落明细（null-deref 单项 2.8 万条、~8MB 只写
  数据），只保留 `dropped_count` + `dropped_by_reason` 摘要；完整明细仍可由
  `secguard plan` 按需输出。

## [0.5.5] - 2026-09-01

### 主题：消除误报 + 扫描会话性能

本版主线两条：把 null-deref / uninit 的最后几类系统性误报（跨文件宏、遍历宏、
判空谓词函数）消掉；再把 orchestrator 对账阶段多出来的 schema 发现 / 裸 SQL
往返消掉，让一次完整扫描会话更快收敛。

### 误报消减（null-deref / uninit）

- **null-deref**：list 遍历宏（`list_for_each_entry` 及 `_safe` 变体，定义在
  `<linux/list.h>` 等扫描树外头文件）——迭代器在 for-init 写入、循环条件判空，
  循环体内必非空，不再误报；apikb 内建 `IteratorMacros` 知识表，命中宏时 kill
  迭代器实参的 null 源。
- **null-deref**：判空谓词函数（`is_empty(p)` 一类，返回 true ⟹ 参数为 NULL）——
  `if (is_empty(p)) goto/return;` 的 fall-through 分支 p 必非空，不再误报；跨文件
  收集谓词函数（.h inline 与子函数统一处理），结构化排除 field 比较
  （`param->f == NULL`）与取反（`!helper`）。
- **null-deref**：跨文件共享宏写入摘要——定义在 .h 头文件的宏（`SAMPLE_Scan` 等）
  现在在每处 .c 调用点可见，宏写入的迭代器 / 输出参数不再被判为可能为空。
- **uninit**：宏定义在 .h 头文件时跨文件共享宏写入摘要——`POOL_FOR` 类池宏写入的
  变量不再误报「读取未初始化值」。
- 新增 `secguard.toml [iterator_macros]` 项目迭代器宏声明（`docs/config.md` 记录
  用法），扫描树外的项目私有遍历宏也走同一套判空逻辑。

### 扫描会话性能（消除对账 / schema 冗余往返）

- `report --audit --output-dir` 现在返回 `audits`（每类型 confirmed / suspected /
  dismissed / auto-confirmed 分解），orchestrator 直接从结构化结果取 verdict 计数，
  不再为出报告 / 对账去裸 SQL 查 findings——消除「猜错列名（`f.type`）→ exit 1 →
  `secguard schema` → 重查」的冗余往返。
- orchestrator Collect+finalize 内嵌 DB schema 速查（`findings` / `scan_stats` 精确
  列名 + 「优先结构化工具、别裸查」），对账收敛为 `status --per-type` +
  `report --audit` 两次结构化调用。

### A5 折叠进 A4（单趟终判，去掉第二趟 AI 复核）

- A5（suspected 二次复核）与 A4 融合：A4 单趟用 Source+Hint + `## Code Context`
  + ≤5 文件跨文件读，直接出 confirmed / suspected / dismissed 终判；`suspected`
  即为最终判定、直接导出，不再要求 `review_status` 盖章。
- `FinalStatus()` 不再丢弃「未 A5 复核的 suspected」——首趟 suspected 与
  confirmed/dismissed 一样是终判；`review_status` 降级为可选的孤例后修覆盖。
- 删除 F9 闸门（`unreviewed_suspected`）与 orchestrator/subagent/DSH/增量检视
  里的 A5 第二趟流程；`--review`/`--review-json` 保留为可选覆盖。
- 预期：AI 阶段省 ~10–30% 耗时，协议少一层（F9、suspected 生命周期、context-overflow 风险点）。

### 代码检视修正（GLM5.2 检视）

- **planner**：Plan 结果构建的 `GetFileByID` N+1 点查询改为批量 `ListFiles` 一次
  加载 FileID→path 映射——高候选类型从数百次 SQL 往返降为 1 次。
- **parser**：`Node.Text()`/`StartLine()` 等访问器补齐 `isNull` 防御，null node
  不再触发 C segfault（此前仅 `Kind()` 有守卫，脆弱契约）。
- **db/status**：新增 `CountEventsByType`（`SELECT COUNT(*)`），`secguard status`
  不再为取计数把整批 security_events 反序列化进内存。

## [0.5.4] - 2026-08-31

### 里程碑：判定提示（Hint）——把分类所需的流事实前移到 Go 后端

此前 AI 对每个 suspected 候选都要打开证据文件、读内嵌 `## Code Context`，这是
suspected 偏重型子代理上下文溢出的根因。本版把管线已算出的流事实压成一行 `Hint`
写进 `candidates/<type>/_index.md`，AI 先按 `Source`+`Hint` 判定，仅 Hint 不足时才
开文件——候选数与「开文件次数」解耦，是候选可批量放大的结构性前提。

- `_index.md` 新增 `Hint` 列（Go 预计算）：`src@N`（空指针来源行）、`certain-null`
  /`maybe-null`（空指针确定性分层）、`tainted`（污点来源）、`weak-guard`（弱守卫）。
- 分类指引全平台同步改为「先按 Source+Hint 判定，Hint 不足才开 Evidence」：
  agent-body（opencode/claude-code/claude-cac 单一事实源）+ command-instructions +
  pr-review + DSH preset；没看全的候选默认 `suspected-kept`，杜绝漏报。
- 补齐 opencode agent frontmatter 的 bash 权限顺序（`secguard*`/`echo*` 提到 `*`
  deny 之前，与 opencode-nga 对齐），修复 `secguard db` 被首匹配 deny 误拒。

### 上下文压缩（0.5.3 继续打磨）

- 扫描 stdout 只回计数、不回整表（`files_with_candidates_count` /
  `existing_findings_count`），避免主上下文在 800 文件场景规划阶段被大 JSON 撑爆。
- 候选证据 `## Code Context` 窗口 15→8 行（仅候选阶段，findings/SARIF 仍 15）。
- 候选分批阈值 80→100：Hint + Code Context 压缩后同上下文可承载 ~2×，恢复 100/批、
  减少 task 数量（超大函数溢出时尾部走 partial-count 显式汇报，不静默丢）。
- null-deref `## Evidence` 补充空指针来源行号，Evidence 自足。

## [0.5.3] - 2026-08-31

### 误报消减（uninit）

- **uninit**：while/if/for 条件内赋值（`while ((c = *str++))`、`if ((x = f()) == -1)`）不再被误判为
  「读取未初始化值」——条件里对左值的写入先于条件求值。
- **uninit**：函数式宏写实参（`#define OUT(x) (x) = ...`、哈希/取模类多参输出宏）计入初始化点，
  宏调用后对该实参的使用不再报未初始化。
- **uninit**：switch 含 `default:` 时修正 CFG 幻影 `entry→join` 边——此前每个 case（含 default）都
  赋值仍被判「可能未初始化」。
- 抽取 `internal/macros` 共享宏写参数分析（`WriteSummaries`/`WrittenArgs` + guard 分析），detector 与
  planner 复用，消除跨包 import cycle 与逻辑重复。
- planner `DefiniteInitFilter` 直接识别条件头赋值与宏输出参数作为 kill（防御性增强，闭掉 planner 侧缺口）。

### 误报消减（null-deref）

- **null-deref**：宏定义 for 循环迭代器判空（`#define FOR(p) for ((p)=...; (p)!=NULL; ...)` 及
  `RW_POOL_FOR_*` 真值判空形态）——宏在 init 写迭代器 + 条件判空，循环体内迭代器必非空，不再误报。
- **null-deref**：guard 宏早返回（`#define CHECK_RET(c, r) if ((c)) return r;`）判空后，调用点之后
  变量必非空，不再误报；区分 `if (cond) return` / `if (!ptr) return` 两种取反形态。
- **null-deref**：if 多条件判空（`if (a == NULL || b == NULL) return;`）同时确立 a、b 非空，不再只
  识别第一个操作数导致第二个被误报。
- **divide-by-zero**：编译期常量符号 + 跨函数返回区间摘要，确定性筛选增强。

### 上下文压缩（主上下文 + 子代理）

- 扫描 stdout 只回计数、不回整表：`files_with_candidates`（数百文件路径）与 `existing_findings`（整表
  findings）改为 `files_with_candidates_count` / `existing_findings_count`，避免主上下文在 800 文件
  场景规划任务阶段就被大 JSON 撑爆；绝对路径从候选文件的 `## Location` 块取。
- 候选证据文件 `## Code Context` 窗口 15→8 行（仅候选阶段，findings/SARIF 仍 15）：分类器已从
  `_index.md` Source 列拿到精确语句、从 `## Evidence` 拿到数据流摘要，Code Context 只需展示局部
  守卫/重赋值。这是 suspected 偏重型子代理上下文溢出的最大压缩杠杆。
- null-deref 的 `## Evidence` 补充空指针来源行号（`assigned NULL at line N` / `possibly-null at line N`），
  使 Evidence 自足，减少为核对来源而整段读取 Code Context 的需求。

### 工作流与部署

- 候选分批阈值 100→80：缓解 200K 上下文下 suspected 偏重型批次的尾部 A5 截断。
- 候选丢失时不再二次下发 task：失败/部分截断/未复核统一改为「丢弃 + 观察项表/缺失类型章节显式汇报
  条数」，流程不中断；F5 新增 partial 判定（`0 < written_count < candidate_count`）；子代理遇超大函数
  （`## Code Context` >200 行）只按 Source 列判定，默认 `suspected-kept` 不 dismissed（避免漏报）。
- opencode-nga bash 权限顺序修正：`secguard*`/`echo*` allow 提到 `*` deny 之前，修复 `secguard db`
  等命令被首匹配 deny 误拒。
- 控制台最终报告移除「修复建议」章节（源码代码块展示），告警与修复已写入 `findings/`。
- claude-cac 不再冗余安装 `plugins/secguard-clang` 平铺目录：pluginLoader 走
  `known_marketplaces.json`→marketplace，`installed_plugins.json` 走 cache，平铺目录既不发现也不登记。

## [0.5.2] - 2026-08-30

### 新功能：配置文件（secguard.toml）

- 新增**可选** TOML 配置 `secguard.toml`，首个配置项 `[trusted_macros] names`（可信访问宏白名单）：
  展开为「字段 + 指针偏移」的第三方/内部 SDK 访问宏，返回指针默认可信、调用方直接解引用不判空，
  因此不报空指针解引用。仅用于宏定义落在扫描范围外（如 SDK 头文件被排除）的场景；宏定义可见时
  仍自动识别，无需配置。
- 配置读取顺序：`--config <path>` > `SECGUARD_CONFIG` 环境变量 > 项目级 `<cwd>/.codeagent/secguard.toml`
  > 用户级 `~/.codeagent/secguard.toml`（项目级整文件覆盖用户级）。
- 安装时在 `~/.codeagent/secguard.toml` 生成带注释模板（不覆盖已有）。
- 二进制部署收敛：只放 PATH 一份（默认 `/usr/local/bin`，不可写回退 `~/.local/bin`），去掉扩展内 bin 副本。

### 新功能：`secguard config` 运行时自解释

- 新增 `secguard config`：显示当前生效配置文件路径与各配置项值（JSON）。
- `secguard config --help` 输出完整配置说明（位置、读取顺序、配置项语义、示例）；
  `secguard config --example` 打印可直接复制的模板。用户不再需要翻文档才知道配置里写什么。

### 误报消减

- **null-deref**：cast 包裹的 output-param（`(void **)&p`）识别为写目标，正确重置 p 的 null 状态。
- **null-deref**：库函数解引用参数（`memset_s`/`memcpy`/`strlen` 等）后，其指针参数视为非空——调用能
  继续到下一句即证明参数非空。消除「初始化后隔几句仍报空指针解引用」误报，kill 沿语义图 CFG 传播。
- **injection（SQL 注入）**：扩展 SQL 执行 sink（`sqlite3_exec`/`sqlite3_prepare`/`mysql_query`/
  `mysql_real_query`/`PQexec`/`PQexecParams`）与格式化函数（`sprintf_s`/`snprintf_s`/`vsprintf_s` 等
  `_s` 变体）的识别，修复 `snprintf_s` 拼接后经 `mysql_query` 执行的静默漏报。针对「非 static 函数、
  参数为 `const char *` 且已知调用方均无污点」的场景降低 SQL 注入误报（call-site const 分析 +
  const char* 启发式）。该启发式**仅作用于 `sql_injection`**，不波及 path-traversal /
  command-injection / format-string——那里 `const char *path` / `const char *cmd` /
  `const char *fmt` 恰是典型可被外部污染的参数声明，仍按「public API 参数保守保留」处理。

### 稳定性与健壮性（发布后检视修复）

- 修复 `planErrors` map 被多 goroutine 并发写导致的 `concurrent map writes` 崩溃风险（加锁保护）。
- 修复每个漏洞类型各自 `NewPlanner` 导致 call-reach 缓存（`sync.Once`）从未跨类型共享、每类型重复
  计算全量调用图可达性的性能回归——改为整个 pipeline 复用同一个 Planner。
- 修复多处 DB/IO 边界错误被 `_` 吞掉导致的静默降级/数据丢失：候选批量加载位置/函数失败时改为
  fail-fast；`UpdateReturnNullable` 读失败不再用零值覆盖已有摘要；graph builders 写边/节点失败
  补 warn 日志；config 解析失败输出 stderr 告警。
- 修复多个 filter（array-oob-precedence / ranker / 7 个 flow filter）的按条 N+1 点查，统一批量加载。
- 修复 `getFilters` 对未知 filter chain 静默回退 default——改为显式 `default` 分支并对未知 chain 报错。
- graph builders 的 `O(函数数 × 节点数)` 扫描改为按行号二分定位；`countLines` 消除整文件二次拷贝；
  `GetLatestScanID` 增加 `id` 稳定 tiebreaker。
- 补充/增强回归测试：`UpdateReturnNullable` 字段保留、`callReachCache` 仅计算一次、全类型 filter
  chain 合法性、空 body for 循环 update 可达性、`isLockedErr`/`countLines`/scanID tiebreaker。

### 部署与安装修复（发布后补丁）

- **OpenCode 新版插件机制**：新版 OpenCode 移除 `extensions/` 目录扫描，改为 `plugin` 数组 + 目录插件。
  secguard-clang 扩展改为自包含插件（`package.json` + `index.ts`），命令/代理/技能/工具由插件
  config hook 在 `plugin.init()` 阶段注册，命令入口 `/secguard-clang/secguard`。`deploy.sh` /
  `install.sh` 改为插件安装 + 幂等注册全局 `opencode.json`，并清理旧版遗留（agent.security-auditor /
  permission.secguard_* / secguard-context）。
- **全新环境找不到 `secguard` 命令**：二进制安装原先在默认目录不可写时只回退 `~/.local/bin`，而全新
  环境里 `~/.local/bin` 常不在 `PATH` 上，导致二进制装好却命令找不到。现在安装时优先选择已在
  `PATH` 上的可写目录（`/usr/local/bin` → 已在 PATH 的 `~/.local/bin` → PATH 上第一个可写目录 →
  兜底 `~/.local/bin`）；若最终目录不在 `PATH` 上，安装脚本会打印醒目告警并给出精确的
  `export PATH=...` 修复命令。
- **`--verify` 误报**：修复 `installed_plugins.json` 注册检查读取了错误的 JSON 层级（误报"未注册"）；
  `--verify` 现在按实际回退位置解析二进制，避免回退场景误报 binary missing。

### 生产验证修复（0.5.2 补丁）

- **claude-cac 插件 commands/agents/hooks 加载失败**：`install.sh --target claude-cac` 只写
  `installed_plugins.json` + `enabledPlugins`，未注册 marketplace，导致 CodeAgent 的 pluginLoader 报
  `plugin-not-found`（skills 走 SkillsCollector 直扫 installPath 所以能加载）。补 `marketplaces/local-secguard`
  目录 + `known_marketplaces.json` 注册及卸载反向清理，`--verify` 同步校验。
- **signed-compare 误报**：`unsigned x > 0`（`x != 0`）和 `x <= 0`（`x == 0`）是合法判断，此前被当成
  "恒真/恒假死逻辑"误报；现仅对真正的重言式（`< 0`、`<= -1`、`>= 0`、`> -1` 及镜像形式）报告，
  负数字面量识别收紧为 `-` 后紧跟数字。
- **uninit 误报（多参数输出宏）**：`RW_POOL_FOR(group_id, pool_id)` 这类第二个形参才是被赋值的循环
  宏，此前只识别第一个形参且读改写判定越过 `;`/`)`/`}` 边界，导致 `pool_id` 被误报 use-before-init；
  改为按形参位置识别输出实参，并把 RHS 截断到语句边界再判定读改写。

## [0.5.1] - 2026-08-29

### 新功能：增量 PR/MR 检视

- 新增 `secguard diff [<base>]` / `secguard pr [--base <branch>]` / `secguard mr` 三个命令，
  只对提交区间（默认 `HEAD~1` 或 `merge-base`）的**变更行**做检视，避免把全仓存量问题
  反复报给工程师。
- 核心机制：git diff 解析变更文件 + 变更行；候选按「sink 行或 flow 源头行落在变更行」裁剪；
  **内容指纹去重**（`findings.fingerprint` = rule + file + function + 语句文本）跨扫描识别
  「已报过的问题」，重复 push / 重复执行幂等、不重复上报。
- 数据模型新增 `review_sessions` 表（稳定 review 锚点）+ `findings.fingerprint` 列（老库自动
  ALTER TABLE 迁移）。
- 输出隔离到 `.codeagent/secguard-clang/reviews/<review_id>/`，不触碰全仓 `scans/`、不影响
  `scans/latest`。
- extension 三平台（opencode / claude-code / claude-cac）新增 `/secguard diff|pr|mr` 命令，
  复用 security-auditor 子代理与 20 个 skills 零改动。

### 性能

- **nullable_source 收敛提速约 19 倍**：`computeRetNullable` 从「全仓库函数 fixpoint」改为
  「候选函数调用闭包内 fixpoint」，并前置 `mayReturnPointer` 预筛返回非指针的函数、批量加载
  files/functions 消灭 N+1 查询、`analyzeDefiniteNull` 复用 CFG。实测 `plan_null-deref`
  33.3s → 1.7s（结果集不变）。

### 误报消减

- **uninit**：`va_start`/`va_copy` 首个参数是写目标而非读取，不再误报 `va_list` 未初始化（#10）。
- **double-free**：互斥路径上的两个 `free`（守卫分支 return + 尾部 free）不再误报（#11）。
- **buffer-overflow**：循环体里的 `<` 比较不再被当作循环上界（#12）。
- **null-deref**：for 循环 update 子句的 copy（`pre = cur`）正确 kill definite null（#13）；
  output-param 写（`init(&p)`）正确重置 p 的 null 状态（#14/#15）。
- **可信访问宏**：展开为「字段 + 指针偏移」的第三方访问宏（如 DPDK `rte_pktmbuf_mtod`，
  含嵌套包装宏）不再作为 null 源，调用方按契约直接解引用、不判空。
- **告警可读性**：uninit 告警带上变量名（`uninitialized variable 'v' used in ...`），快速定位（#16）。

### 扩展

- 对齐跨平台子代理步数上限（OpenCode `steps: 200` → `30`，与 Claude Code `maxTurns: 30` 一致）。
- 失败枚举新增 `context-overflow`，区分「上下文耗尽」与「步数耗尽」。
- F9 未复核疑似项闸门、大类型分 chunk 写回升级为硬性要求。

## [0.5.0] - 2026-08-28

### 性能：消除 null-deref 大类型的"逐个回填"与重复转存

- **A5 批量复核 `--review-json`**：新增 `secguard report --review-json <file>`，把整批
  `{id, review_status, review_reasoning}` 在**一个子进程 + 一个 SQLite 事务**里落盘，
  取代原先逐条 `--review --id` 的子进程循环（该循环是 null-deref 大类型执行到 55 分钟
  的直接原因）。OpenCode 的 `secguard_report` MCP 工具 `reviews` 动作改为内部走
  `--review-json` 批量；`agent-body.md`/`command-instructions.md` 同步改为批量写。
- **`--write-json` 事务化**：整批 findings 在单个事务内 upsert（一次 WAL fsync），
  取代逐行 autocommit（每次一行一次 fsync）。
- **源文件读取缓存**：`--audit` 同一进程内对同一源文件只读一次（findings/ 逐条 markdown、
  result.sarif、result.xlsx 三处共用缓存），消除高体积类型下对共享源文件的重复读盘。
- **避免逐块重复 finalize**：`secguard_report` 新增 `finalize` 参数（默认 true），大类型
  拆批写入时中间块传 `finalize: false`，只在最后（或 orchestrator 的单次 `--audit`）渲染
  一次 `report.md`/`result.sarif`/`result.xlsx`/`findings/`。
- **源上下文内嵌，消灭逐候选 source READ（AI 阶段最大耗时点）**：候选阶段
  `candidates/<type>/_index.md` 每行新增 `Source` 列（该 file:line 的原始语句），
  `candidates/<type>/NNN_*.md` 新增 `## Code Context`（±窗口源码）。AI 分类时直接读内嵌源码，**不再对每个候选发一次 source
  READ 工具调用**——这一步把 AI 阶段从 O(候选数) 次工具往返降为 O(1) 次读取 + 纯生成，
  是 800 文件仓从 30-50 分钟压到 15-20 分钟的关键杠杆。`agent-body.md`/
  `command-instructions.md` 同步改为"从内嵌源码分类，禁止逐候选 source READ"。
- **流水线确定性层直接落库（auto-confirm，独立状态一等公民）**：`suspicion_level ==
  "confirmed"` 的候选（definite-null、常量越界、弱算法、sizeof 指针、signed-compare、
  硬编码密钥、OOB 读等"已被检测器/流程证明"的一层）在 scan 阶段直接写进 findings 表，
  status 用**新增的 `auto-confirmed` 状态**（findings.status CHECK 已扩展），`FinalStatus`/
  `EffectiveStatus`/`normalizeVerdict` 都把它映射为 `confirmed` 供导出，因此它作为机器结论
  一等公民进入 result.sarif/result.xlsx/findings/，但**与 AI 结论可区分**。`scan_stats.final_count`
  现只统计待 AI 复核的 suspected/possible，`status --per-type` 的 `written_count` 排除
  `auto-confirmed`（只数 AI 写的），所以 resume 逻辑不会被机器行掩盖；audit-report 新增
  "Auto-confirmed" 列 + "Auto-confirmed by pipeline" 汇总行。scan 输出新增
  `auto_confirmed_count`。reasoning 前缀 `Pipeline-proved (auto-confirmed)` 保留供人可读。
- **候选索引按类型拆分（per-type `_index.md`）**：`report.md` 退化为"摘要 + 每类型计数 +
  输出文件"，每类型的候选表（含 `Source` 列）移到 `candidates/<type>/_index.md`。子代理只
  读自己类型/区间的 `_index.md`，不再每个子代理都读整份 report.md，省上下文 + 省 token。
- **`_index.md` 增加 `Evidence` 列（修复端到端 File not found）**：候选表从 `report.md`
  拆出后，索引里一度只有 `# | Function | File:Line | Variable | Suspicion | Source`，
  没有给出候选证据文件的确切文件名（`NNN_<file>_<line>.md`）。子代理打开 suspected/possible
  候选的 `## Code Context` 只能靠猜，漏掉行号/目录前缀/扩展名净化就报 `File not found`。
  现 `Evidence` 列由共享的 `candidateFilename()` 与磁盘实际文件同一来源生成；`agent-body.md`/
  `command-instructions.md` 改为"用 `Evidence` 列原样打开，禁止猜名"；并同步修正 deepseek-harness
  预设、OpenCode `secguard_scan`/`secguard_plan` 工具描述里残留的"候选详情在 report.md"旧语义。
  新增 `TestWriteTypeIndex_IncludesEvidenceFilename` 锁住该契约。

### 数据口径：最终导出只保留 confirmed + suspected-kept

- 新增 `Finding.FinalStatus()`：`suspected-kept`（A5 复核后仍疑似的）映射为 `suspected` 导出，
  而**未经过 A5 复核的裸 `suspected` 是不完整结论，一律从 `result.sarif`/`result.xlsx`/
  `report.md`/`findings/` 中剔除**（`EffectiveStatus()` 保持不变，供 CI 门禁/`--status`
  过滤等仍按原始语义使用）。`--audit` 响应新增 `unreviewed_suspected` 计数 + 告警，
  提示 orchestrator 重跑 A5 而不是静默丢弃。
- **`--write-json` 补齐 `--scan-id` 校验**：与单条 `--write` 对齐——空 `--scan-id` 先从
  `latest` 继承，非空则校验 `scan_stats` 存在，未知 id 直接报错退出。此前批量写可被
  静默落到一个错写/不存在的 scan 上，导致 orchestrator 的 `--audit --scan-id` 永远读不回
  这批 findings（静默漏判）。新增 `TestReportCmd_WriteJsonRejectsUnknownScanID`/
  `TestReportCmd_WriteJsonAcceptsKnownScanID` 锁住该契约。

### 编排：子代理完成后 orchestrator 停止卡住

- `command-instructions.md` 新增 F7（OpenCode `task` 工具是同步返回、Claude Code 是异步
  `task_notification` 事件，二者不可混用）与 F8（orchestrator 回合只有输出最终报告后才允许
  结束；拿到所有子代理结果后必须同一回合内 Collect+finalize 并输出报告，禁止停在
  "任务跑完但没 finalize、计时仍走"的中间态）。
- **消除 skill 命名空间歧义**：`command-instructions.md` 明确 `secguard-clang` 是扩展/插件
  命名空间、**不是 skill 名**，禁止 `Skill("secguard-clang")` 或任何带命名空间的 skill 调用，
  只加载 `secguard types` 里的裸 kebab-case 类型名——避免 orchestrator 开场误调
  `Skill("secguard-clang")` 报 "not found"。

### 部署修复：Claude Code 插件注册

- `deploy.sh claude-code` 之前只把文件拷进 `~/.claude/plugins/secguard-clang/`，未做插件
  注册（官方 Claude Code 靠 `plugins/installed_plugins.json` + `settings.json` 的
  `enabledPlugins` 发现插件），导致 TUI `/` 里找不到命令。现补齐与 `install.sh` 一致的注册：
  复制到 cache 目录 `plugins/cache/local-secguard/secguard-clang/<version>/`、写
  `codeagent-extension.json`、`sg_register_plugin` + `sg_enable_plugin`，并用仓库 `VERSION`
  覆写 plugin.json 里的陈旧版本号。命令为 `/secguard-clang:secguard`（冒号命名空间）。

## [0.4.9] - 2026-08-27

### 宏调用点错误恢复：消除跨检测器的漏报与误报

宏拆循环（`#define LIST_FOR_EACH(...) for (...) {` + 配对的 `END` 宏）在调用点没有
分号，tree-sitter 会把宏调用与紧随其后的循环体语句粘成一个带 ERROR 节点的畸形 AST，
把解引用 / 下标 / 赋值节点吞掉。此前这会导致多种检测器在同一类代码上漏报或误报，
本版本统一恢复这些被吞的节点：

- **null-deref**：`->` 字段访问（读/写）、`[]` 下标、`*` 显式解引用（读/写）在宏
  调用点被吞时，从 ERROR 节点 / `binary_expression` 恢复操作数；带括号的合法乘法
  `f() * (x = 1)` 不会被误判为解引用。
- **uninit**：宏循环体内被吞的赋值左值（`q = 1` 的 kill）与读取（`total += q`）恢复，
  消除 `confirmed` 误报（`a_kill`）与读取漏报（`b_read`）。
- **use-after-free**：`extractFieldAccess` / `subscriptAccess` 从 ERROR 节点恢复基变量，
  宏循环体内 `q->msg[0]` 类 use 不再漏报。
- **buffer-overflow**：`subscriptBaseIndex` 恢复数组名与常量下标，宏循环体内
  `arr[10] = 1`（定长数组越界写）不再漏报。

### 稳定性与可观测性

- **parser 空节点保护**：`Node.Kind()` 对零值 node 返回空串而非解引用 nil C 指针，
  堵住 flow filter 在文件重读失败 / `function_definition` 无 body 时的整进程段错误。
- **divide-by-zero 根因收敛**：detector 补发 `variable`（divisor），planner 侧
  `ConvergeByVariable` 按 divisor 合并同根因除法；report 的 Variable 列从整条表达式
  变为 divisor。
- **scan 输出 `plan_errors`**：收敛步骤失败的漏洞类型在 scan 结果中显式暴露具体错误，
  与 `status --per-type` 的 `terminal_state: "unknown"` 区分开，不再把「planner 崩溃」
  误读为「从未分发」。

### 测试

- 新增宏回归矩阵：`zz_null_deref_macro_test.go`（10 用例）、`zz_uninit_macro_test.go`
  （2 用例）、`zz_uaf_bof_macro_test.go`（2 用例），覆盖上述所有恢复路径与防误报守卫。

### 编排修复（Claude-CAC / Claude-Code Bash 平台）

- 修复 `security-auditor` 子代理的 `<tmpdir>`/`<db_path>` 占位符歧义：原先
  `agent-body.md` 与子代理 prompt 只写 `<tmpdir>` 却不定义，纯 Bash 平台（无 MCP
  工具）下子代理只能猜路径，JSON 被写到错误位置，导致「缺少某类型 JSON 文件」并
  误触发第二轮扫描。现统一从 `scan_dir` 派生绝对路径：`<db_path>` =
  `<scan_dir>/../../.sgre/sgre.db`、`<tmpdir>` = `<scan_dir>/../../.sgre/.tmp/`。
- 修复 F5 上报二次校验：改用 `status --per-type` 的 `candidate_count`/`written_count`
  作为权威，`candidate_count == 0` 的类型判为 `done`（成功）而非 `empty-output`，
  消除对「本就 0 候选」类型的无谓重试。
- 修复 OpenCode-nga 子代理 Bash 权限误判：`security-auditor` 头部新增强警告（Bash
  仅限 `secguard *`，`pwd`/`echo`/`ls` 被拒是预期、不代表 Bash 不可用），并在
  `agent-body.md` 补全 `--write-json` 的精确 JSON schema（此前 schema 只写在
  orchestrator 指令里，子代理看不到会写错字段）。
- 修复 F1 重试决策不再盲信子代理自报的 `api-quota-exhausted`（LLM 会误报），并禁止
  在仍有 `candidate_count > 0 && written_count == 0` 的类型时运行 `report --audit`。
- 修复 null-deref 出参写误报：`assignedVariable` 此前把 `*out = f()` 错误归因为
  `out = f()`，使出参 `void **out`/`handle_t *out` 被标记为 nullable 源，紧接着的
  `if (*out == NULL)` 被误判为 null-deref。现与 `assignTargetName` 语义一致，对
  `pointer_expression` 返回空；真 `p = NULL; *p = 1` 仍正确报 confirmed。
- 修复 OpenCode-nga 大类型上下文溢出：`LARGE_CANDIDATE_THRESHOLD` 500→100，新增
  `SPLIT_CANDIDATE_THRESHOLD=100`（>100 候选的类型拆成多个子代理、各处理 ≤100 候选
  范围），并强制子代理对 >50 候选的类型**分批写**（每批 ≤50 条、写完立即
  `--write-json`），避免一次性写巨型 JSON 数组把尾部候选静默丢弃。

### 采用 Apache-2.0 开源许可

将项目许可由「专有」切换为 **Apache License 2.0**（OSI 认可的正式开源协议）：

- 新增仓库根 `LICENSE`（Apache-2.0 官方原文，版权归属 `An Gang`）。
- 插件清单（claude-code / claude-cac / opencode / opencode-nga）与 `release/lib.sh`
  的 `license` 字段统一为 SPDX 标识 `Apache-2.0`。
- 版权/作者统一：`author` 由 `Zhuque Security` 改为 `An Gang`，`displayName` 由
  `Zhuque SecGuard` 改为 `SecGuard`；README（中/英）License 小节同步更新。

### 语义图数据质量与稳定性

- **graph_edges / graph_nodes 跨扫描累积修复**：图每次扫描全量重建却从不清理，N 次
  扫描后边表 N 倍膨胀、变更文件重索引后旧 node/edge 永久残留。新增 `db.Store.ClearGraph`，
  scan/index 在重建图前先清空（顺带清理死表 `variables`）。
- **variables 表死写路径移除**：`DataFlowBuilder` 不再写只写不读的 `variables` 表
  （含 `isHeapAllocation` 子串匹配把 `char *my_malloc_log` 误判为 heap 的缺陷）。
- **call_graph 同名 static 函数不再坍缩**：`funcMap[f.Name]=f.ID` 后者覆盖前者，导致被
  遮蔽函数无 CALL 入边、call_reach 误判不可达而丢候选；改为 name→[]ID，每个同名各发边。
- **PARAM_BINDING 跨文件前向引用修复**：单遍遍历在文件序靠前的调用点查不到靠后文件的
  callee 参数，约半数跨文件参数绑定静默丢失；改为两阶段（先全量收集 params 再发边）。
- **外部函数身份 + call_line 修正**：malloc/strcpy/free 等外部函数此前坍缩为同一节点，
  现按函数名区分；CALL 边的 `call_line` 由被调函数起始行改为调用点行。
- **ALIAS field 属性修复**：字段/元素别名（`q = p->f`）此前按全变量别名参与 freed 传播，
  造成 UAF 假阳性；现 `field != ""` 的别名不再参与全变量 freed 传播。
- **静默退化补日志**：graph / evidence 的 `forEachFile` 文件读取/解析失败此前静默跳过
  （安全工具隐性假阴性），现补 `Warn` 日志。
- **RETURN 边注释诚实化**：修正 `computeRetNullable` 关于「消费 RETURN 边」的误导性注释
  （当前仍从 AST + function_summary 重推，RETURN 边留待后续接线）。

### 性能

- **N+1 批量化**：新增 `ListFunctionsByIDs` / `ListLocationsByIDs` /
  `ListSummariesByFunctionIDs`（500 分片），替换 seed / null-model / ret-nullable 三处
  逐条点查，事件/候选上千时不再逐条打点查询。

### unchecked-return 精度

- **透传分配器不误报 wrapper**：`xxx_malloc(n) { return malloc(n); }` 的 wrapper 本身
  不再被报「malloc 未判空」（判空责任已移交调用方）。
- **变量透传形式**：`xxx_malloc(n) { void *p = malloc(n); return p; }` 同样视为透传
  分配器（wrapper 不误报、调用方不判空告警）；`p = malloc; p[0]='x'; return p` 这类
  「return 前已解引用」仍正常告警。
- **跨函数传播**：调用透传分配器（`p = xxx_malloc(n)`）后不判空，现在会正确告警；
  `passthroughAllocFuncs` 用单调不动点识别 wrapper 及 wrapper 套 wrapper。

### 空指针解引用误报修复

- **跨函数 null guard 被静默丢弃（主因）**：`interprocedural.go` 的 `loadEventVarIndex`
  用 `map[string]string` 反序列化事件属性，但 `NULL_GUARD` 事件带整数 `scope_start`/
  `scope_end`，反序列化失败导致所有判空守卫被丢弃、`guardVars` 恒为空——被调函数内
  「判空后再解引用参数」的跨函数场景全部被误报。改为只反序列化 `variable` 字段的结构体。
- **守卫变量名带前导括号**：`guardVarName` 在 `==` 切开 `(p == NULL)` 时留下孤立的左括号，
  NULL_CHECK/TRUTH_CHECK 守卫记录成 `"(p"` 而非 `"p"`，导致 `GuardFilter` 的 scope 匹配
  失效。补剥孤立括号。

### 未初始化误报修复

- **纯写宏识别为输出**：`#define GET(x) do { (x) = get(); } while(0)` 这类给实参赋值的
  函数式宏，此前被 stack-uninit 当成「按值读」而误报未初始化。新增 `macroWriteSummaries`
  识别「取地址 `&x`」或「`x = <与 x 无关的 RHS>`」的纯写宏，跳过其裸标识符实参。
  刻意不匹配读改写（`x += v` / `x++` / `x = x+1`）与按值函数读（`f(x)`）——这些仍读
  未初始化值，是真缺陷，照常报告。

### 部署与指令

- **security-auditor A5 指令补全**：`agent-body.md` / `command-instructions.md` 补上
  `written` 数组格式（`{file,line,id}`）、完整 `secguard report --review --id
  --review-status --review-reasoning --db` 命令、`secguard db`/`secguard schema` 回退
  查询，并禁止 python3/sqlite3 直连 DB（消除 shell-only 子代理在 A5 环节反复自纠错的
  三类错误）。

### 测试

- 新增 graph 回归：同名 static 函数 CALL 边、跨文件 PARAM_BINDING。
- 新增 unchecked-return 回归：透传 wrapper 不误报、调用方不判空告警、调用方判空不告警。
- 新增 `tc75_guarded_passthrough_param` 回归：判空后解引用参数不产 finding，控制用例
  `TC04`（未判空）仍产 finding。
- 新增 `tc76_macro_output_param` 回归：纯写宏实参不产 finding，按值函数读仍产 finding。

## [0.4.7] - 2026-08-26

### 新增 arm64 (aarch64) Linux 发布支持

补齐 `linux/arm64` 目标的构建与发布能力，使 SecGuard 引擎可在 ARM Linux
（AWS Graviton、Apple Silicon 上的 Linux、树莓派 64 位等）上原生运行：

- **CI 构建矩阵新增 `linux-arm64`**：在 `ubuntu-latest` 上用 zig 交叉编译
  `aarch64-linux-musl`，产出与 `linux-amd64` 一致的 musl 静态链接二进制
  （可运行于任意 glibc/musl 发行版）。
- **`build-packages.sh` 目标矩阵新增 `linux arm64`**，本地打包与 CI
  `--assemble-only` 均会产出 `secguard-linux-arm64`。
- **安装侧无需改动**：`sg_detect_arch` 早已把 `aarch64` 映射为 `arm64`，
  `sg_select_binary` 会在 ARM Linux 上自动选择 `secguard-linux-arm64`。

## [0.4.6] - 2026-08-25

### 修复两类"守卫事实被重赋值污染"的假阴性

`range_analysis.go` 由 `if` 条件推导的"非空 / 上界"事实此前不因后续整变量重赋值而失效，导致两类漏报：

- **null-deref**：`if (p == NULL) return; p = NULL; return *p;` —— 守卫建立"p 之后非空"，但 `p = NULL` 没失效该事实，dereference 检测器直接跳过发射事件、GuardFilter 又按旧 scope 二次误删，definite null-deref 漏报。修复：`NonZeroAt` 在"RHS 可能为零"的重赋值处 kill；`null_guard` 的 EARLY_RETURN / REASSIGN_GUARD scope 在首次重赋值处截断（`guardScopeEnd`）。
- **buffer-overflow**：`if (n <= cap) { n = 1000; memcpy(dst, src, n); }` —— 守卫推导 `n ≤ cap`，但 `n = 1000` 重赋值后上界失效，`UpperBoundAt` 仍返回旧上界，溢出被错误抑制。修复：`UpperBoundAt` 在守卫体内任何重赋值处失效。

`RangeFacts` 的重赋值跟踪重构为"行号 + RHS 文本"：`NonZeroAt` 只对"可能为零"的重赋值 kill（`v = 5` 重新确立非零，避免除零回归），`UpperBoundAt` 对任何重赋值 kill。

### 性能与可维护性

- **memory-leak RAII 配对不再每候选重读盘**：原 `functionHasFrees` 对每个 `_create/_destroy` 候选都 `os.ReadFile` + 全文件 `FindAll`，改为每文件一次 free 预扫描（`freeFuncs` 按函数 ID 存）。
- **`extractFunctionBodyFrom` O(F²) → `functionBodyMap` O(1)**：memory/resource/race/uninit + free_summary 六处调用统一换成每文件建一次 body map。
- **删除死代码** `flowResult.reachingAtExit`（含误导性的 "leak condition" 注释）。
- **`ownership.go` 补契约注释**：检测器=宽口径主判定，图级 OWNERSHIP_TRANSFER=窄口径安全网。

### 测试

- 新增 `tc74_raii_create_destroy` 回归（RAII 路径原本零覆盖）。
- `zz_review_verify_test.go` 的 TEMP 草稿转成真 recall 断言（4 个流敏感 FN 用例全 KEPT）。
- 新增 `range_analysis_test.go`，直接断言 `UpperBoundAt` 有/无重赋值两个行为。

### 生产验证修复

- **OpenCode skills 权限**：`security-auditor` 子代理补 `external_directory` 权限，分类时加载 skills 不再弹目录访问确认框。
- **claude-cac 插件注册格式**：`sg_register_plugin` 之前把条目写到 `installed_plugins.json` 顶层、且写成裸对象、缺 `scope` 字段，CodeAgent CLI 无法识别插件（`/secguard-clang:secguard` 不出现）。改为 `plugins[key] = [{scope, installPath, version, installedAt, lastUpdated}]`；`sg_unregister_plugin` 同步改为操作 `plugins`。
- **发布说明只发当前版本**：release body 由整份 `CHANGELOG.md` 改为提取当前版本小节（新增 `release/release-notes.sh`）。

## [0.4.5] - 2026-08-25

### 安装器与插件注册修正

- **CodeAgent 插件注册**（claude-code / claude-cac）：安装时向
  `installed_plugins.json` 注册插件、在 `settings.json` 的 `enabledPlugins` 中启用，并在
  插件目录与 `plugins/cache/local-secguard/` 各写一份 `codeagent-extension.json` 运行时清单；
  卸载时同步注销并清理 cache。缓存复制改用 `/.`（`*` 不匹配点文件，会漏掉
  `.claude-plugin/`/`.cac-plugin/` 清单）。
- **修复卸载不清理权限**：`sg_remove_permissions` 的 Python 代码里模块级 `return` 是
  SyntaxError，权限移除从未生效（被 `|| true` 掩盖），改为 `sys.exit(0)`。
- **opencode-nga 清单改名**：`code-extension.json` -> `codeagent-extension.json`、
  `code-extension-install.json` -> `.codeagent-extension-install.json`（安装占位符替换逻辑
  不变）；安装/部署时清理 <=0.4.4 遗留的旧清单名，避免同目录两套清单。
- **修复 SARIF 双击找不到文件**：`candidates.sarif` / `result.sarif` 的
  `artifactLocation.uri` 由裸绝对路径改为 `file://` URI（裸绝对路径不是合法 URI，SARIF
  查看器按相对引用解析后报 "Unable to find <file>"）；相对路径仅做斜杠归一化保持相对。
- **修复 claude-code / claude-cac 不并行分类**：`/secguard` 命令的 `allowed-tools` 补齐
  子代理分发工具（`Agent`，旧版为 `Task`）与编排所需工具（`Write`/`Edit`/`TodoWrite`/
  `Skill`），并统一指令中的工具名。此前编排器无法派发 `security-auditor` 子代理，被迫
  单上下文顺序处理大扫描，导致上下文耗尽并报 `unknown`（上下文限制）。
- **修复 claude-cac 子代理模型不可用**：`security-auditor` 移除硬编码的 `model: sonnet`，
  子代理改为继承当前模型（等效 general-purpose）。此前 fork 环境无 `sonnet` 模型别名，
  并发派发的 4 个子代理全部报「子代理类型需要不可用模型」而失败。
- **修复 codeagent-extension.json 的 author 字段类型**：OpenCode-NGA / CodeAgent 格式要求
  `author` 为字符串，此前写成对象 `{name,url}` 导致 opencode-nga 扩展无法注册，改为
  `"author": "Zhuque Security"`（`sg_write_codeagent_extension` 同步修正）。

## [0.4.4] - 2026-08-24

### 生产环境安装与部署修正

修复多平台 agent 扩展的安装位置错误，并按官方约定新增两个开源分支部署方案。

- **Claude Code 改走官方插件目录**：不再把整套扩展塞进 `~/.claude/skills/`（那是全局
  单技能目录），改安装到 `~/.claude/plugins/secguard-clang/`（`.claude-plugin/plugin.json`
  清单 + commands/agents/skills/hooks）。
- **OpenCode 清理误装配置**：安装/卸载时移除 OpenCode 扩展目录里误残留的
  `.claude-plugin`/`.claude-plugins`（张冠李戴）。
- **新增 `claude-cac` 平台**（Claude Code 开源分支）：部署到 `~/.cac/plugins/secguard-clang/`，
  清单改为 `.cac-plugin/plugin.json`，其余与 claude-code 一致。
- **新增 `opencode-nga` 平台**（OpenCode 开源分支）：部署到 `~/.config/opencode/extensions/secguard-clang/`，
  `extension.json`->`code-extension.json`，新增 `code-extension-install.json`（其 `source`
  由占位符在安装时替换为实际路径），其余与 opencode 一致。
- 权限清单补齐 `types`/`schema` 两项，`--target` 支持 4 平台（opencode / opencode-nga /
  claude-code / claude-cac / all），build-packages.sh / install.sh / uninstall.sh / deploy.sh
  全部同步。

### 修复 result.sarif / result.xlsx 文件定位与代码上下文缺失

- **修复 result.sarif 同一类型重复出现**：agent 用「绝对路径」与「截断相对路径」各写一次
  同一缺陷时，因唯一索引含 `file_path` 落成两行，导致同一 rule 输出两份。写入时
  `resolveFindingFilePath` 归一化路径、审计时 `dedupeAndNormalizeFindings` 收敛重复行。
- **修复 report.md 截断路径**：`shortFile`（只留最后两段）改为 `displayPath`（仓库相对/
  绝对完整路径），agent 不再抄走不可定位的截断路径。
- **修复双击找不到文件 / 缺代码上下文**：`candidates.sarif` 与 `result.sarif` 的
  `artifactLocation.uri` 改为绝对路径；`report.md`/`result.sarif`/`result.xlsx` 均能解析
  源码并嵌入代码上下文。
- `result.sarif` 规则去重把 legacy CWE 归一化到 canonical（如 CWE-89→CWE-78），避免
  injection/crypto-misuse 因混用 CWE 拆出两条同名 rule。

### 调度与提示词修正

- **Scale Gate 强制约束**：`total_candidates > 200` 时禁止 SEQUENTIAL，并行不可用时须明确
  告知用户而非擅自降级；缺失类型失败原因澄清 `maxturns-exceeded`（特指子代理）与
  `unknown`（从未分发）语义。
- **候选文件读取性能**：明确「扫描阶段」的 `report.md` 是候选索引（其逐类型表已含
  `File:Line` + `Suspicion`），禁止为取 file:line 逐个 READ `candidates/<type>/NNN_*.md`。
  说明：`report.md` 是双阶段文件——扫描后暂为候选索引，`report --audit` 时会从 findings
  表覆写为最终综合报告，与 `result.sarif` 同源（仅展示形式不同）。

### 漏洞分层筛选精度增强

- **path-traversal 跳过带 cast 的字符串常量**：`fopen((const char *)"/etc/x", ...)` 此前因
  参数文本以 `(` 开头（而非 `"`）被误判为非字面量，报 CWE-22。`isStringLiteralText` 现在
  先剥离前导成对括号再判断字面量，这类常量路径不再进入 AI。
- **null-deref 把「确定为空」反映到 suspicion**：此前所有 null-deref 候选一律标
  `confirmed`，AI 只能橡皮图章式全盘确认。现在 must 分析已算出的 `has_definite_null`
  （`p = NULL` 在每条路径都成立）反映到标签上——确定为空 → `confirmed`（AI 轻量核对），
  可能为空（malloc 返回 / 函数返回）→ `suspected`（AI 深度推理、可 dismiss）。让 AI 的
  工作量对齐管道的确定性，而不是无差别确认。

## [0.4.3] - 2026-08-23

### result.xlsx Excel 导出（供研发团队集中确认）

findings 落库后，研发团队需要在表格里定位、分析、确认每一条漏洞。本轮为
`secguard report --audit` 新增 `result.xlsx`：单 sheet（`Findings`）、13 列，每行一条
可行动 finding（confirmed + suspected，dismissed 排除），让研发不打开源码树也能在
一张表里完成确认。

- **`report --audit` 自动生成 `result.xlsx`**：从 `findings` 表重生成，与 `result.sarif`
  同生命周期（分类前不存在，`--audit` 响应新增 `xlsx_path`）。单向导出——不回读，
  表格里的修改不回写数据库。
- **13 列自包含**：序号 / 漏洞类型 / CWE / 严重级别 / 结论 / 置信度 / 文件 / 行号 /
  函数 / 问题摘要 / 详细分析 / 修复建议 / 代码上下文。漏洞类型由
  `TypeForCWE(rule_id)` 反查，摘要走 `summary → reasoning → evidence → function_name`
  回退链，修复建议与 `[exception check]` 一并带入。
- **代码上下文列**：内嵌 ±`--context-lines`（默认 15）源码窗口，命中行标 `>`、等宽
  字体渲染；`--context-lines 0` 时该列留空（源码不得外流的仓库）。
- **表格能力**：冻结表头 + `A1:M{n+1}` 自动筛选 + 按列宽优化，按
  漏洞类型 → 文件 → 行号排序，输出稳定、可集中管理。
- 新增 `report.WriteXlsxFromFindings`（`sgre/internal/report/xlsx.go`）与 4 个测试，
  `ResultXlsxFile = "result.xlsx"` 常量，接线 `cli/report.go` audit 块与 `--audit`
  帮助文本；新增依赖 `github.com/xuri/excelize/v2`（纯 Go、无 cgo）。

## [0.4.2] - 2026-08-23

### sgre 引擎 semantic graph 收敛能力提升

基于 c-vuln-benchmark 样例项目扫描分析：98 个候选中 57 个为 suspected（58%），
全部需 AI 读源推理，导致 9 分钟扫描耗时。本次通过增强 filter 链确定性收敛能力，
预计减少 ~14 个 suspected 候选进入 AI 分类阶段。

#### 代码层

- **unchecked-return ReturnCheckFilter (REQ-1)**：新增 `filter_return_check.go`，
  使用 parser AST 分析调用点上下文。裸调用（`malloc(size);`）与赋值/声明后无
  后续空值/错误码检查的调用升级为 confirmed。过滤器**只升级、不 dismiss**——
  “返回值已在后续 if 中检查”这类候选由检测器在事件层直接抑制，避免过滤器
  误把“后续 if 只是解引用使用”（`p = malloc(); if (p->len > 0)`）当成检查而
  漏报真缺陷。同时收紧检测器 `checkedVars`：`if (p->len > 0)` 测试的是 `p->len`
  而非 `p`，不再把 `p` 记为已检查；`if (!e->buffer)` 只把 `e->buffer` 记为已
  检查、外层 `e` 保持未检查（修复 `field_expression` 在 `unary_expression` 中
  的误判）。unchecked-return 从 default 链移至专用链
  （call_reach → safe_function → return_check）。
- **sizeof-misuse 指针层级 + typedef 解析 (REQ-2)**：新增 `evidence/typedefs.go`
  的 typedef 解析表——tree-sitter 给的是语法树不是语义类型解析，但
  `typedef` 声明（`type_definition` 节点）本身就在树里，检测器据此**传递地**
  解析“是否是指针类型”。解析表是**跨文件**的：`buildGlobalTypedefs` 遍历
  `store.ListFiles` 把每个被索引文件（含 `.h` 头文件，多数 typedef 都定义在
  头文件里）的 typedef 汇总到一张表，检测器在每个文件内 clone 后叠加本文件的
  typedef（本文件 typedef 遮蔽头文件），故 `types.h` 里 `typedef char *cstr_t`
  在 `main.c` 中也能被解析。单级指针 `T *p`（且 T 解析后不是指针）的
  `sizeof(p)` 恒为指针宽度、是确证 CWE-467（category `sizeof_pointer`，
  confirmed）；指向指针的 `T **p` 或 `T *p` 且 T 是指针 typedef（`typedef char
  *cstr_t; cstr_t *s`）分配指针数组时 `sizeof(p)` 是正确尺寸、仅 suspected
  （category `sizeof_pointer_ambig`）。
- **signed-compare typedef 解析 (REQ-3)**：`unsignedVars` 改为按 declarator 取
  声明名（`unsigned int x = n;` 取 `x` 而非初始化表达式里的 `n`，多声明符
  `unsigned a, b;` 取 `a` 与 `b`），并把类型判断从“整条声明文本子串”改为
  “类型说明符 + typedef 解析”（`typedef unsigned int my_uint; my_uint m;
  if (m < 0)` 可识别），typedef 解析同样走 `buildGlobalTypedefs` 跨文件表，
  头文件里的 `my_uint` 也能识别。检测器仅在声明类型可证明为 unsigned 时才
  emit，故 category `signed_compare` 设为 confirmed，DefaultSuspicion 保留
  suspected 兜底。
- **buffer-overflow format_overflow 分层 (REQ-4)**：把原来的单一
  `format_overflow` 拆为两档——`format_overflow`（常量输出长度已证明
  ≥ capacity，confirmed）与 `format_overflow_var`（含非常量参数、只可能溢出，
  suspected）。原 `formatCanOverflow` 对“任何非常量参数”都返回 true，会把
  `sprintf(buf, "%d", n)` 误判为确定性溢出；分层后 AI 只对确证分支走轻量验证。

#### 测试

- 新增 `filter_return_check_test.go`：覆盖裸调用、赋值已检查、赋值未检查、
  声明已检查、外层未检查/内层 struct member 已检查，以及“后续 if 只是解引用
  使用而非空值检查”的回归用例（`if (e->size > 0)` 应保留为 confirmed 而非
  误判 checked）。
- 新增 registry 配置测试：验证 sizeof-misuse（`sizeof_pointer` confirmed /
  `sizeof_pointer_ambig` suspected）、signed-compare（`signed_compare` confirmed）
  的 CategoryConfidence、unchecked-return FilterChain、buffer-overflow
  format_overflow / format_overflow_var 两档 CategoryConfidence。
- 新增跨文件 typedef 测试夹具 `testdata/tc73_cross_file_typedef/`（`types.h`
  定义 `my_uint`/`cstr_t`，`main.c` 使用）与
  `TestNewDetector_SignedCompare_CrossFileTypedef` /
  `TestNewDetector_SizeofMisuse_CrossFileTypedef`：验证头文件 typedef 能跨文件
  解析（`my_uint` 触发 signed-compare、`cstr_t *s` 判 suspected 而非
  over-confident confirmed）。
- 新增 `TestPlan_UncheckedReturn_UsesReturnCheckFilter` 集成测试。

#### 指令层

- **Confirmed 零读源契约强化 (REQ-1)**：`extension/shared/agent-body.md`
  Pipeline Confidence Tiers 的 confirmed 条目从模糊 "Spend minimal effort"
  精确化为分层硬约束——禁止重推导性读源（`Do NOT re-derive the dataflow or
  re-prove the defect by reading the source file`）、允许验证性查看（`You MAY
  verify the reported file:line by viewing the cited line and its immediate
  context (±3 lines)`）、明确判定条件（confirm/dismiss）、声明不影响
  suspected/possible 候选。配合 sgre-graph-convergence 将 ~9 个 unchecked-return
  及 sizeof-misuse/signed-compare 升级为 confirmed，确保这些候选处理耗时趋近于
  轻量验证开销。
- **Confirmed 处理流程模板 (REQ-2)**：`extension/shared/command-instructions.md`
  新增 confirmed 专用处理流程——Sequential loop 和 Parallel dispatch 按
  suspicion_level 分流（confirmed 走轻量验证路径、suspected/possible 走完整
  推理路径）、批量 confirm 优化、F6 异常读源审计（三分判定：验证性查看 /
  异常读源违规 / 边界待人工复审）。

### 扫描可靠性增强（基于真实扫描会话日志分析）

#### 代码层

- **CLI 子命令 `--help`/`-h` 拦截 (F6)**：`secguard report --help` 等此前
  fallthrough 执行子命令默认逻辑。新增 `usage.go` 为全部 9 个子命令提供独立
  帮助文本，`root.go` 在 dispatch 前拦截 `--help`/`-h`，顶层 `--help` 行为不变。
- **SQLite 并发写端争缓解 (F7)**：`busy_timeout` 从 5000ms 调大至 10000ms；
  `UpsertFinding`/`InsertFinding` 接入 `withBusyRetryID` 指数退避重试（50→100→200ms，
  最多 3 次重试），复用此前未调用的 `isLockedErr()`；`--write-json` 输出新增
  `failed_count`/`failed_details`（含错误分类 `write-busy`/`write-error`）并写
  stderr 审计日志，杜绝静默丢失。
- **断点续扫 per-type 状态查询 (F8)**：新增 `secguard status --per-type
  [--scan-id <id>]`，返回每类型 `candidate_count`/`written_count`/`terminal_state`
  （done/in-progress/pending/unknown），以 DB 实际写入为权威。零 schema 变更
  （复用 `scan_stats` + `findings` 聚合）。

#### 指令层

- **批次容量硬上限 (F2)**：`command-instructions.md` 新增 Batch Capacity Configuration
  配置块（`MAX_TYPES_PER_BATCH=4`、`MAXTURNS=30`、`TURNS_PER_TYPE_ESTIMATE=6`），
  派发前强制校验 `批次类型数×6 < 27`，单类型候选 >500 独占子代理。
- **调度时序合规 (F3)**：要求全部子代理在同一 turn 内连续派发（间隔 ≤10s），
  Monitor 等待期间禁止并行 Bash。
- **长扫描超时策略 (F4)**：>100 文件或预估 >120s 时直接用 Monitor/timeout≥600s，
  禁止 `sleep N; tail`。
- **子代理结构化上报协议 v1 (F5)**：`agent-body.md` 定义 JSON 上报块
  （`format_version`/`processed_types`/`failed_types`），空结果走 DB 二次校验。
- **子代理失败检测与降级 (F1)**：终态三态判定（success/failed/empty）、重试上限 2、
  API 402 标记 missing-type 不重试、Finalize 前置终态确认、报告新增缺失类型章节。

## [0.4.1] - 2026-08-23

### Bug 修复

- **report.md 展示 candidates 而非 findings**：`report.md` 此前仅在扫描阶段从
  `planner.PlanResult.Candidates` 生成（展示 pipeline 疑似级别），`report --audit`
  不会覆写它。AI 分类完成后，用户看到的仍是未分类的候选，与 `findings/` 目录和
  `result.sarif` 矛盾。新增 `WriteReportFromFindings`，在 `report --audit` 时从数据库
  findings 表重新生成 `report.md`，只含 confirmed + suspected（dismissed 排除），
  与 `result.sarif` / `findings/` 对齐。同步更新 extension 指令
  （`command-instructions.md`、`secguard_report.ts`、`agent.cordis.yml`）文档化
  report.md 的双阶段语义。
- **deploy.sh 安装 opencode 到项目级目录**：`sync_project_local` 将 opencode 配置
  写入 `$SCRIPT_DIR/.opencode`（项目级），污染被扫描仓库。移除该函数及其调用，
  仅保留用户级安装（`~/.config/opencode/`）。

## [0.4.0] - 2026-08-22

### 语义图能力补齐 + 区间/锁序/共享访问分析 + 分类并行化

#### 语义图与收敛（补齐 7 个图缺口 + 2 个正确性缺陷）

- **RETURN 传播**：新增 `RETURN` 边，跨函数传播返回空指针/释放态。
- **字段敏感 copy/kill**：`q = p->f` 复制字段级 source；整变量重赋值失效其 `p->*` 事实。
- **区间传播（range propagation）**：新增 `range_flow.go` 前向整数区间分析，含
  **widening**（修复循环不收敛导致的死循环），供除零与整数溢出过滤消费。
- **锁序（lock-order）**：新增 `LOCK_ORDER` 边 + `LockOrderFilter`，检测互斥锁环。
- **共享访问（shared-access）**：新增 `GLOBAL_ACCESS` 边 + `SharedAccessFilter`，
  检测线程函数对同一全局变量的竞争写。
- **对象身份**：别名/所有权转移在 free/use 上的身份区分。
- **宏层（macro）**：识别释放宏、安全释放宏（置 NULL）、宏空指针源。
- **正确性修复**：must-lattice 交汇；`p = f()` copy-kill；for-continue 边指向更新；
  confirmed 降级判定修正。

#### 新过滤器/检测

- `divide-by-zero`（RangeFilter）、`integer-overflow`（IntOverflowGuardFilter）、
  `deadlock`（LockOrderFilter）、`race-condition`（SharedAccessFilter）。

#### DB / CLI

- `edge_type` 枚举扩展（`RETURN`、`LOCK_ORDER`、`GLOBAL_ACCESS`）。
- `UpsertFinding` 幂等写入（scan_id+rule_id+file+line+function 去重）。
- `secguard report --write-json <file|->` 批量写（一次命令写一整类）。
- 扫描开始时清理 `.sgre/.tmp`（临时 JSON 落项目目录，不进 `/tmp`）。

#### Agent 分类并行化 + 平台落库修复

- **规模闸门**：`total_candidates ≤ 200` 串行分类（单上下文更快更省），`> 200` 才
  派并行子代理。
- **瘦身 worker prompt**：子代理只带分类规则 + 置信度分层 + A5 + 写纪律，不再背负
  完整报告格式与 Full-Scan 流程。
- **A5 复用上下文**：复核默认用首轮已读源码 + 已落库 reasoning，仅首轮未读时才开
  文件（计入同一 ≤5 文件预算）。
- **OpenCode 子代理落库修复**：`security-auditor` 改为 `edit: allow` +
  `bash(secguard*)`（plugin 工具不授予子代理），`secguard_report` 工具内部改走
  `--write-json` 单子进程。
- **Claude Code 子代理工具补齐**：`tools` 增加 `Write` + `Skill`。

#### 文档

- README/README-CN/CLAUDE 同步边类型与 range/macro/lock-order/shared-access 说明；
  新增 `docs/classification-parallelism.md`。

## [0.3.6] - 2026-08-21

### 修复样例项目基准验证暴露的回归 + 补齐缺失工具

在 `examples/c-vuln-benchmark`（77 用例 ground truth）上实跑一轮：
precision 100.0% / recall 97.7% / false-pos 0.0%（唯一 miss 是多行 `sprintf` 的
行号差一）。但会话日志自检发现三处真实缺陷，均已修复：

#### 修复

- **A5 复核后 `result.sarif` 停在复核前状态**：`secguard_report` 的 `reviews`
  批次会改变 EffectiveStatus（dismissed/suspected-kept/confirmed），但工具封装
  在 reviews 路径不再跑 audit，导致 `result.sarif` 落后一版（把已 dismiss 的
  条目仍显示为 `warning`）。现在 reviews 批次后统一跑一次 audit，重新生成
  `result.sarif` + `audit-report.md` 并重对账 `findings/`，保证三处口径一致。
- **`secguard_scan` 摘要重建读取已废弃字段**：Go 侧早已不再返回
  `evidence_packages`，TS 包装仍读它来拼"Candidates by Type"，导致该表为空。
  改为读 `candidates_by_type`。
- **缺失 `secguard_types` 工具**：指令要求"先调 `secguard types` 发现类型清单"，
  但 OpenCode 扩展里根本没有这个工具（agent 被迫退回用 skills 目录猜类型）。
  新增 `secguard_types.ts` 包装，并在 `opencode.json` 授权表补上权限。

#### 性能

- `secguard_report` 封装抽取统一的 `runAudit`，避免写路径与 review 路径各复制
  一份 audit 逻辑；audit 仍在写批次与 review 批次后各跑一次，成本可接受。

### 修复生产环境缺失 findings/ 与 result.sarif：强制判定落盘 + 纠正 Agent 误读

本版把 `findings/` 与 `result.sarif` 改为"判定阶段产物"（扫描阶段只产候选）。生产
验证发现 Agent 会"先分析完所有类型、最后再写 findings"，结果**从未调用
`secguard_report`**，于是判定只存在于对话里，`findings/` 与 `result.sarif` 一个都没有。
同时暴露出一批流程/约束缺陷：命令名写错（`secguard_scan` 当 bash 命令）、加载了别的
产品的带前缀技能（`crs-*`）、safe-function 分类规则读反、弱加密被降级为"borderline"、
路径反复试错。本轮只改流程与约束，不动扫描/判定核心逻辑。

#### 变更（extension/shared + deepseek-harness，纯提示词/约束层）

- **强制"边分析边落库"**：全扫描与过滤扫描工作流都明确"分析完一个类型立即
  `secguard_report` 写该类型 findings，再进入下一个类型"，并显式禁止"全部分析完最后
  一起写"——这被标为导致 `findings/`/`result.sarif` 为空的根因。
- **收尾强制验证产物**：所有类型写完后必须读 `<scan_dir>/result.sarif`（非空）并
  列出 `<scan_dir>/findings/`；缺失即视为"判定未落盘"，先修 `per_finding_warning`
  再交付报告。
- **命令名与技能命名空间约束**：明确 OpenCode 工具名带下划线（`secguard_scan`），
  bash 里才是 `secguard scan`；技能只能加载 `secguard types` 里的精确 kebab-case 名，
  `crs-*` 之类前缀属于其它产品，禁止加载，找不到即停。
- **分类规则澄清**：safe function 是默认 false-positive 但要校验本次调用的安全合同
  （size 是否说谎、返回值是否该查）；弱加密（DES/3DES/MD5/SHA-1/RC4/rand）一律
  confirmed，不许以"legacy/可能有意为之"降级。
- **路径处理**：用 candidate 文件 Location 块里的绝对路径直接读源码，禁止试错。


### 修复 findings/ 目录语义：候选与判定分层，误报不再进入复核面

0.3.5 把逐条 markdown 收纳进 `findings/` 时，让**扫描管线**和**AI 判定**写同一个目录：
扫描阶段先按候选写文件，AI 判定阶段再原地重命名/改写。一个目录两个写者、两种语义，
由此派生出三个现场问题：判定后缀丢失、误报仍然写进 `findings/`、候选文件里同时出现
"Suspicion Level: confirmed" 和 "Status: _pending_"。本版本按根因分层重构，不是逐个打补丁。

#### 变更（破坏性：输出目录结构）

- **候选与判定分成两棵树**：扫描阶段的候选证据写入 `candidates/<vuln-type>/NNN_<file>_<line>.md`（Layer 3，唯一写者是管线）；`findings/<vuln-type>/NNN_<file>_<line>_<confirmed|suspected>.md` 只由 AI 判定生成（Layer 4，唯一写者是 DB 投影）。目录语义与 4 层数据模型对齐。
- **findings/ 只收要人处理的结论**：判为 dismissed（误报）的条目**不再生成文件**，判定与理由记入 DB 并标注到对应 `candidates/` 文件的 `## AI Verdict` 小节——排除可审计，但不干扰员工确认。
- **判定后缀不再可能丢失**：`findings/` 里的文件只在有判定时创建，文件名必带 `_confirmed` / `_suspected`。
- **候选文件不再伪装判定**：移除 `- **Status:** _pending_`，suspicion level 明确标注为 `(pipeline prior, not a verdict)`，并给出 `AI Verdict: _unclassified_`。

#### 新增

- **判定文件自包含源码片段**：`## Code Context` 段落嵌入缺陷处上下各 15 行源码（带行号，问题行 `>` 标记），审阅者无需跳回源码即可判断。新增全局 `--context-lines <n>` 调整窗口，`--context-lines 0` 完全关闭源码嵌入（源码不得外流的仓库）。
- **SARIF 携带源码片段**：verdict 阶段的 `result.sarif` 为每条结果补 `region.snippet` 与 `contextRegion.snippet`，IDE/CI 可直接渲染代码。
- **SARIF 按阶段拆成两个文件（破坏性）**：扫描阶段写 `candidates.sarif`（未判定候选，**全部 level=note**，管线先验放进 `properties.suspicion_level`）；`result.sarif` 只由 `report --audit` 从判定生成，**分类前不存在**。CI/IDE 对准 `result.sarif` 即不可能把收敛前候选当缺陷——这是"一个文件两种语义"这个根因在 SARIF 侧的最后一处出口。两个文件均带 `runs[0].properties.stage`。
- **`report --audit` 对账重建**：新增 `report.ReconcileFindings`，按 `findings` 表重建整棵 `findings/` 树并清扫 DB 不认的残留文件——AI 批量排除却没落盘、批次中断、写入漏参数等情况都能自愈。
- **写入不再静默失败**：`report --write` / `--review` 返回 `per_finding_action` 与 `per_finding_warning`（并打到 stderr）；缺 `--scan-id` 时自动继承 `scans/latest` 并回报 `scan_id_source`；`--audit` 报告仍无 scan_id 的 finding 数量。

#### 修复

- **`report --write` 漏传 scan_id 即静默丢判定**：这是 0.3.5 后缀"丢失"的直接原因（OpenCode 工具从不传 `--output-dir`，agent 漏传 `scan_id` 时整条落盘链路无声跳过）。现在 latest 回退 + 显式告警，工具封装也补齐 `--output-dir`。
- **重复扫描留下幽灵文件**：`scan` 写输出前清空 `candidates/` 与 `findings/`（两者完全派生于本次扫描），避免旧序号候选与失效判定残留；已落库的判定由 `report --audit` 重新生成。
- **同一位置多次判定的投影顺序**：`ReconcileFindings` 按位置取最新 finding（最大 id），磁盘状态不再依赖行序。
- **A5 复核降级未清理文件**：`--review` 判为 dismissed 时删除此前的判定文件，`suspected → confirmed` 正确改名，不再出现同一问题两个后缀并存。

## [0.3.5] - 2026-08-21

### 对外文档：5 级收敛管线 + per-finding 目录结构调整

对外叙事从"4 级收敛管线"升级为"5 级收敛管线"，明确 A5 二次审查层（复合补全层）定位；per-finding markdown 统一收纳到 `findings/` 子目录。

#### 文档

- **5 级收敛管线**：README / README-CN 的 hero、Pipeline 图、数据模型表刷新为 5 层叙事——A1–A4 确定性收敛（产不出推理链与修复策略）+ AI 首轮分类对所有发现补全 `summary`/`reasoning`/`exception_check`/`fix_strategy` + A5 复合补全层对疑似逐条二次确认。
- **A5 复合补全层定位**：明确 A5 只接语义图证不了的 suspected 残余，经过 A5 仍留下的 suspected 是真正"需人工判断"的情形，最终报告通过 `EffectiveStatus()` 统计 A5 之后的裁决。

#### 变更

- **per-finding 目录**：逐条证据 markdown 从 `<vuln-type>/` 收纳到 `findings/<vuln-type>/`，新增 `FindingsDir` 常量，同步更新 `markdown.go`、`RewritePerFinding`、测试与全部文档。

## [0.3.4] - 2026-08-21

### 报告输出协议增强 + 隐藏 bug 修复

报告层新增 A5 二次审查与结构化证据链，scan-id 加 `sc_` 前缀；完成一轮隐藏 bug 审计，evidence 层写入错误不再被静默吞掉，消除静默 false-negative。

#### 新增

- **A5 二次审查层**：report 新增第二轮审查，输出自描述状态后缀与结构化 reasoning/fix，状态机接线 A5。
- **SARIF 证据链**：`result.sarif` 丰富化，附结构化 evidence chain；per-finding markdown 幂等重写并裁剪冗余字段。
- **scan-id 前缀**：scan-id 从 `YYYY-MM-DD_HHMMSS_<6-hex>` 改为 `sc_YYYY-MM-DD_HHMMSS_xxxxxx`，保证 `latest` 符号链接排序在前。

#### 修复

- **evidence 写入错误不再静默吞掉（critical）**：22 个 detector 统一迁移到 `emitEvent` helper，`InsertLocation` 失败（locID=0 触发外键违规静默丢事件）与 `InsertEvent` 失败现均上报，杜绝静默 false-negative。
- **injection ConvergeKey**：去重键改用 sink 变量而非 function+category，修复跨 sink 误合并。
- **path-traversal 误报**：收敛 file-operation 洪泛并给出具体修复建议。
- **taint**：丢弃无 tainted caller 的静态参数 sink。
- **convergence**：从源头消除 deterministic suspected，并接线 A5。
- **隐藏 bug 一批**：EffectiveStatus 传播、detector 错误处理、review 状态行更新、legacy-CWE 反查、空 rule_id 保护；`--status` 改用 EffectiveStatus + confidence 截断 + review-status 校验。

#### 文档

- DEVELOPER 补状态机与分层归属说明；`docs/output-protocol.md` 同步 scan-id 与证据链变化。

## [0.3.3] - 2026-08-20

### 轻函数隔离 + 守卫感知误报抑制（Redis 4,837 → 2,931，-39.4%）

新增轻量数值范围分析模块，并修复六类误报根因，Redis 全管线收敛结果从 4,837 降至 2,931（~22× 压缩）。

#### 新增

- **`evidence/range_analysis.go`**：轻量区间传播核心模块（RangeFacts / AnalyzeBounds /
  NonZeroAt / UpperBoundAt / IfsInFunc），识别 `if(x<N)`、`if(x!=0)`、`if(x==0) return`
  等 guard，为下游 detector 提供守卫界查询。

#### 修复

- **null-deref 跨函数隔离（critical）**：`AnalyzeBounds` 接收 per-file 所有 ifs 会跨函数
  混事实（`open_handle` 的 `if(!h) return` 建立 h 非零，`read_handle` 的 `h->fd` 行号更大
  被误抑制）。改用 `IfsInFunc` 按函数隔离，null-deref 972→872（-100）。
- **uninit formB 精确匹配**：if 条件引用赋值变量的判断从子串匹配改为 identifier 精确匹配，
  避免 `rc` 匹配 `rc2` 子串误判。uninit 2347→951（-1396）。
- **free_summary nullGuardedWrite**：去掉 `!p`/`p==NULL`/`p==0` 误判分支（这些条件为真时
  p 是 NULL，写在 if 体内不安全）。
- **buffer_overflow bounds 守卫界**：`detectUnsafeCalls` 算 bounds 传给
  `checkBoundedCopyOverflow`，变量 size 有守卫界 ≤ capacity 则安全。
- **divide_by_zero 反向 early-return guard**：接入 `AnalyzeBounds` 补齐
  `if(d==0) return; a/d;` 模式（-3）。
- **int_overflow filter category 扩展**：switch case 加 `"integer_overflow"` category，
  让一般整数溢出也走守卫界抑制。

#### 文档

- README / README-CN：Redis 收敛数据刷新（4,837→2,931，~13×→~22×），"逼近 CodeQL" 描述
  更新（已实现轻量区间分析）。

## [0.3.2] - 2026-08-19

### 样例基线对齐至 100%（74 用例 · 100% precision / 100% recall）

修复五例存量漂移 + p7 语义图用例，并顺带修复四处检测器缺陷：

- **memcpy 变量长度越界未应用边界检查（回归）**：`checkBoundedCopyOverflow` 对
  caller 可控的变量 size 直接报 `bounded_copy_var_size`，未先查 `hasPrecedingBoundsCheck`，
  导致 `if (n >= sizeof(dst)) return; memcpy(dst, src, n)` 被误报。已补前置边界检查。
- **`_s` 资源泄漏误报**：`if (f) { fclose(f); }` / `if (fd >= 0) { close(fd); }` 正守卫
  包裹释放，失败路径（f==NULL / fd<0）本无资源，却被路径分析判为泄漏。新增
  `isGuardedRelease`/`positiveGuardOn` 识别该模式。
- **注入漏报**：`snprintf(cmd, ..., user_input); system(cmd)` 未把格式化实参的污点
  传播到 dst。新增 `formatCopies`（sprintf/snprintf 变参实参 → dst 的 copy），并让
  非 static 函数形参（外部可控）按"可能被污染"播种为 entry taint。
- **p7 语义图用例**：use-after-free 用 `*p`/`*q`（检测器识别解引用，不识别 `p[0]`）。

基准门禁 `scripts/validate-benchmark.py` 实测：TP=41 / FP=0 / TN=33 / FN=0。

## [0.3.1] - 2026-08-19

### 关键缺陷修复（e2e 自检发现）

- **全管线漏报（critical）**：`connection.go` 的 DSN 用 `_busy_timeout=5000` 设置 busy_timeout，
  但 modernc.org/sqlite 只识别 `_pragma` 参数，`_busy_timeout` 被静默忽略 → busy_timeout 实为 0 →
  并行 detector（4 连接写文件库）触发 SQLITE_BUSY 时立即失败，且 `InsertEvent` 错误被吞 → **大量
  检测事件静默丢失**（1-CFA 污点、`n*4` 溢出等候选在 `secguard scan` 全管线不浮出，聚焦单测却通过）。
  改为 `_pragma=busy_timeout(5000)` 修复。
- **scope-leak（critical）**：`secguard scan <子目录>` 时，累积索引里其它目录的历史文件仍被检测，
  候选泄漏到目标之外。新增 `scopeToTarget` 按 target 路径收窄候选。
- **taint 过滤器 fail-closed**：`computeReturnsParam`/`computeRetTainted`/`computeParamTainted`
  不再吞 DB 错误返回空摘要，改为传播错误并在摘要失败时保留全部候选（宁可不收敛，不可静默漏报）。

### DeepSeek Harness 适配

- 新增 DSH（DeepSeek Harness / Cordis）Agent preset：`extension/deepseek-harness/`
  （`preset.yml` + `agent.cordis.yml`，persona 即"角色"），`release/install-dsh.sh` 安装脚本。
- SecGuard 的 20 个 skill 零改动兼容 DSH 的 SKILL.md 格式；README 新增三平台说明。

### 样例基线增强

- `examples/c-vuln-benchmark/` 新增 `p7_graph_effect.c`（语义图消费）、`p8_value_analysis.c`
  （值分析）、`p9_secure_func.c`（`_s` 契约）、`p10_interproc_taint.c`（1-CFA）四组硬骨头用例。
- 基线纳入 P8-01..06、P9-01..05、P10-01..04 共 15 例（全绿）。
- 门禁脚本 `scripts/validate-benchmark.py` 从读 stdout 的 `evidence_packages`（已移除）改为读 SARIF。

## [0.3.0] - 2026-08-19

对标 CodeQL / Infer / Coverity 的两大差距攻坚：**值分析/区间域（RangeAnalysis lite）** 与
**1-CFA 过程间上下文敏感**。核心打法是"静态分析识别风险形态 + 大模型推理兜底"——静态分析
证明不了的模糊边界（变量 `n` 会不会真的溢出），emit 为 suspected/possible 候选带证据交 AI Agent
推理论证，充分发挥大模型对 API 契约与调用点语义的理解能力。

### 值分析 / 区间域（RangeAnalysis lite）

- **变量界定溢出检测**：`malloc`/`calloc` 的 `n*m`、`n*sizeof(T)`、`n*K`、`n±K` 等 CWE-190 模式，
  以"操作数是否函数形参（caller 可控）"为门控——局部有界变量不误报。
- **守卫常量传播**：`if (n < CONST)` 前置守卫界收敛加法/乘常量溢出候选（区间域轻量版）。
- **strncpy/memcpy/memmove 变量长度越界**：`bounded_copy_overflow`（confirmed）/
  `bounded_copy_var_size`（possible）；memcpy 从 SafeFunctions 分支解耦，strncat 保留 append 保守语义。
- **修复两个静默漏报**：`bounded_copy_overflow` 未入 buffer-overflow 的 seed 允许列表、且被
  SafeFunctionFilter 因 `strncpy` 属 SafeFunctions 误删——此前 strncpy 溢出从未到达 AI Agent。

### Annex K `_s` 安全函数契约分析

业界普遍把 `_s` 函数当"无条件安全"，SecGuard 按契约逐个校验：

- **13 个拷贝类**（memcpy_s/memmove_s/memset_s/strcpy_s/strncpy_s/strcat_s/strncat_s/sprintf_s/
  snprintf_s/vsprintf_s/vsnprintf_s/asctime_s/ctime_s）：三方比对 `declared capacity` vs `真实容量`
  vs `required size`，抓"说谎的 size"（`char buf[10]; memcpy_s(buf, 100, src, 50)`）与约束违约。
- **scanf_s/sscanf_s/fscanf_s 逐转换宽度校验**：解析格式串对齐 `(buffer, size)` 变参对，
  `secure_scanf_overflow`（confirmed）/`secure_scanf_var_size`（possible）。

### 1-CFA 过程间上下文敏感（形参敏感摘要）

- **`returnsParam` 跨函数 fixpoint**：多级 passthrough（`wrap2(s){return id(s);}`）正确传播返回污点。
- **`entrySeeds` 形参污点回流**：由污染形参派生的局部 sink（`char *cmd = s; system(cmd)`）不再漏报。
- **`computeParamTainted` 链式 fixpoint**：`main → A → B → C` 跨任意跳数传播形参污点。

### 测试

- 新增 `tc64`–`tc70` 夹具与 10+ 回归测试（含 `-race` 并发门禁）；`go test -race ./...` 0 数据竞争。

## [0.2.1] - 2026-08-19

### P1 竞品弱项改进（并行化 + 结构化证据链）

基于 `docs/pk/competitive-analysis.md` 的 P1 弱项分析，实施两项改进：

- **并行检测管线**：graph builder（5 个）、detector（21 个独立 + Interprocedural 后置）、planner（20 个）全部并行化，连接池从 1 放宽到 4 + busy_timeout=5000ms。大代码库（redis 11K 函数）扫描时间显著下降。
- **`--timeout <秒>` 超时控制**：`context.WithTimeout` 包 scan 顶层，超时后所有阶段（index/graph/detector/planner/report）协同取消，不再无限挂起。
- **`GetOrCreateGraphNode` 原子化**：`graph_nodes` 加 `UNIQUE(entity_type, entity_id, properties)` 约束 + `INSERT OR IGNORE`，消除并行 builder 的 SELECT-then-INSERT 竞态。
- **SARIF codeFlows 2 步路径**：`Candidate` 加 `SourceLine` 字段，`NullableSourceFilter` 从 `flowResult.nodeIn`（reaching-definitions 源节点）提取源行号，SARIF result 加 `codeFlows` 结构（source→sink 2 步 threadFlow），GitHub Code Scanning 可直接展示"null 引入→解引用"路径。

### 架构清理

- **删除 migration 层**：DB 每次全新创建（`InitSchema` 幂等），不存在旧表迁移场景。移除 `migration.go` 全部代码及对应测试。

### 发布前反向自检修复

并行化改造后的一轮反向自检，发现并修复两个并行引入的回归（均通过 `go test -race ./...` 全量竞态检测）：

- **`parser.ParseCached` 数据竞争（崩溃级）**：并行 graph builder / detector / planner 共享同一 `Parser`，但 `ParseCached` 直接读写 `cache`/`parsers` 两个 map 无锁，多 goroutine 并发解析同一文件时触发 "concurrent map writes" panic。加 `sync.Mutex` 串行化 map 访问与 tree-sitter Language 引用计数；新增 `TestParseCached_Concurrent`（-race）回归门禁。
- **strncpy 有界拷贝溢出双重上报**：`checkBoundedCopyOverflow` 命中溢出后返回 false，回落通用 buffer-overflow 路径，同一调用被上报两次（`bounded_copy_overflow` + `buffer_overflow`）。改为 bounded-copy 大小比对作为权威处理路径，命中即跳过通用路径；`TestBoundedCopyOverflow` 断言单次上报。
- **`GetOrCreateGraphNode` 吞掉 INSERT 错误**：`INSERT OR IGNORE` 的 `ExecContext` 错误曾被 `_, _ =` 丢弃，DB 写入失败会被静默吞掉；改为检查错误（`INSERT OR IGNORE` 下 UNIQUE 冲突不产生错误，任何返回错误都是真实故障）。

## [0.2.0] - 2026-08-19

语义图完成度与收敛引擎的全面升级：把"声明未用"的语义图边真正落库并接入收敛管线，把数据流引擎从 null/free 扩展为可复用的污点/所有权/锁集引擎。这是对标业界同类产品（CodeQL / Infer / Semgrep 的 C 语义分析）的第一版。

### 竞品对标改进（精度 + 可集成性 + 召回率）

基于与 CodeQL/Infer/Coverity/Semgrep 的竞品分析（`docs/pk/competitive-analysis.md`），实施三项最高 ROI 改进：

- **suppression 持久化回路**：扫描启动时从 DB 加载 `status='dismissed'` 的 findings，按 `(file, line, rule_id)` 跳过已审阅误报，AI 不再重复审同一批 FP。新增 `--baseline <scan-id>` 只报与上次扫描相比新增的 finding。`internal/cli/suppression.go`。
- **CI gate**：`secguard scan --fail-on confirmed` 有 confirmed finding 时退出码 2，`--fail-on suspected` 退出码 3。从"AI 助手"升级为"可阻断 CI 的 gate"。
- **SARIF fingerprints + suppressions**：SARIF result 加 `fingerprints`（稳定指纹，GitHub 跨扫描追踪）和 `suppressions` 字段结构。
- **`malloc(n * sizeof(T))` 溢出检测**：`integer_overflow.go` 的 `sizeCalcExprs` 放开 `var * sizeof(T)` 模式——这是 CWE-190 最经典的 CVE 模式（CVE-2021-43267 等），此前被显式排除。
- **`strncpy(dst, src, n)` 大小比对**：新增 `BoundedCopyFunctions` 集合（strncpy/strncat/memcpy/memmove），当 n 是常量且 > dst 容量时报 `bounded_copy_overflow`。此前 strncpy 被列入 SafeFunctions 完全跳过。

### 语义图层（补齐 + 修复）

- **5 种边从"声明未用"到真正落库**：`ALIAS`（`q=p`/`q=p->f`/`q=p[i]`）、`OWNERSHIP_TRANSFER`（return-to-caller / store-to-global）、`RELEASE`（free/close 站点）；新增 `PARAM_BINDING`（实参→形参）、`RETURN`（callee 返回→caller 接收变量）。构建器：`internal/graph/{alias,ownership,interproc}.go`。
- **修复 `GetOrCreateGraphNode` 去重 bug**：原查询只按 `(entity_type, entity_id)` 去重、忽略 `properties`，导致同函数内所有 `variable_ref` 塌缩成同一节点、`DATA_FLOW` 边源/目标指向同一节点。修复为按 `(entity_type, entity_id, properties)` 去重。
- **删除 `BRANCH` 边**（声明但从未使用，CFG 分支结构无需落库）。

### 数据流引擎扩展

- **污点追踪**（`filter_taint_source.go`）：injection / path-traversal / format-string 从"仅 call-reach"升级为路径敏感 source→sink 分析（gen=污点源、kill=确定无污点、copy=赋值）。
- **过程间污点**：return-taint（`computeRetTainted` 沿 RETURN/CALL 边做不动点）+ param-taint（`computeParamTainted` 沿 PARAM_BINDING 边正向传播），消费语义图边。
- **别名传播**（`null_flow.go` 的 `loadAliases`/`expandGenToAliases`）：修复 `q=p; free(p); *q` 漏检（`findAliases` 扩展到普通赋值语句）。
- **resource-leak 所有权+路径分析**：对齐 memory-leak，return-to-caller / store-to-global 不算泄漏，错误路径漏关正确识别。

### 检测器升级

- **race-condition 锁集**：从"任意锁范围"升级为 CFG 级 must-hold 锁集 + 跨函数交集，识别条件加锁、不同 mutex 保护、跨线程函数竞态。
- **deadlock 传递闭包环**：从 2 环反向对升级为 Tarjan SCC 强连通分量检测（A→B→C→A）。
- **integer-overflow 路径敏感**：`int_overflow_guard` 过滤丢弃被小常数边界保护的尺寸计算。
- **退役旧 BuildCFG**：uninit 迁移到语句级 `StmtCFG`，删除 `internal/graph/cfg.go`；修复 `NodeAt` 行碰撞（控制流头节点 vs 叶子语句）。

### 修复

- `StmtCFG.NodeAt` 对"头节点 + 单语句体"同行返回头节点而非叶子语句，导致 `hasLeakingPath` 把 if 头加入 avoid、堵死所有路径（潜伏 bug，memory-leak 也受影响）。

### 发布前检视修复

v0.2.0 发布前最后一轮检视发现并修复的问题：

- **SARIF/markdown 报告版本号硬编码 `0.1.3`**：新增 `report.ToolVersion` 变量，由 `cli/root.go` 在启动时注入 `cli.Version`，确保报告始终携带实际发布版本。
- **10 处 graph builder `Build(ctx)` 返回值被丢弃**：`scan.go` 和 `index.go` 中 5 个 graph builder 的 `(*BuildResult, error)` 返回值被完全忽略，Build 失败时 scan 继续跑并产出"成功"报告但 graph 层空，导致静默漏报。全部改为检查 error 并 `return 1`。
- **删除 migration 层**：DB 每次全新创建（`InitSchema` 幂等），不存在旧表迁移场景。移除 `migration.go` 全部代码（`migrateSchema`/`migrateFindingsTable`/`migrateSecurityEventsTable`/`migrateGraphEdgesTable`/`migrateGraphNodesUnique`）及对应测试。
- **race_condition lockset map aliasing**：`acc.lockset = ls` 直接赋值共享 `heldByLine[line]` 底层 map，后续 `delete(acc.lockset, m)` 污染 `heldByLine[line]`，同一行多 global 访问时 lockset 计算错误。改为深拷贝。
- **5 处 `InsertEvent` error 丢弃但计数器递增**：`resource_leak`/`memory_leak`/`interprocedural`/`crypto_misuse`/`null_source` 中 DB 写入失败时事件未落盘但 `EventsCreated++`，统一为 `if _, err := ...; err == nil { EventsCreated++ }`。
- **`db_test.go`/`definite_null_test.go` 缺 `//go:build !nosqlite` tag**：导致 CLAUDE.md 声称的 `go test -tags nosqlite ...` 命令实际失败。
- **`crud_findings.go` 缺 crypto-misuse LegacyCWEs**：补全 `CWE-326`/`CWE-338`。
- **`schema_test.go` event_type 覆盖不全**：从 16 个补全到 26 个。
- **scan-id 后缀 4-hex→6-hex**：`TestGenerateScanID_Uniqueness` 因 4-hex 后缀碰撞概率 7.6% 而 flaky，增加到 6-hex（碰撞率降至 0.003%），同步更新 pattern/文档/测试。
- **CLAUDE.md edge_type enum 文档过时**：移除已删除的 `BRANCH`，补全 `PARAM_BINDING`/`RETURN`。

## [0.1.5] - 2026-08-17

狗粮测试（生产冒烟测试）后的全面自检与修复。重点解决管道死锁导致 report.md 不落盘、Agent 上下文被原始候选污染、findings 不持久化、DB schema 不可发现等致命问题。

### 修复

- **管道死锁导致 report.md 不落盘**：`secguard scan` 原先将 398KB+ JSON（含完整 `evidence_packages`）输出到 stdout 后才写 `report.md`，stdout 管道缓冲区仅 64KB 导致 Go 进程阻塞在 `fmt.Fprintln`，永远执行不到 `Write()`。修复：移除 `evidence_packages`，替换为 `candidates_by_type` 摘要（stdout 从 398KB→几 KB）；JSON 输出移到 `Write()` 之后；新增强制落盘验证（`os.Stat` 检查 `report.md` + `sarif.sarif` 存在且非空，失败返回退出码 1）。
- **`secguard plan`/`secguard query` 候选污染 Agent 上下文**：原先完整 candidates 直接输出到 stdout（上千行），触发 OpenCode 截断并存到 `~/.local/share/opencode/tool-output/`，诱导 Agent 读取截断文件并触发权限弹窗。修复：candidates 写入文件（`plan-<vuln>-<ts>.json`），stdout 只返回摘要 + `candidates_file` 路径。
- **`secguard_scan`/`secguard_plan` catch 分支返回原始大输出**：工具异常时不再透传原始大输出，改用正则提取 `scan_id`/`scan_dir` 返回精简信息，避免触发 OpenCode 截断。
- **安装包二进制权限检测失败**：`release/lib.sh` 的 `sg_select_binary()` 移移除 `[ -x "$candidate" ]` 检查（zip 解压后权限为 644 无 +x 位），仅保留 `[ -f "$candidate" ]`。
- **`secguard report` 无 findings 时返回 `[]`**：改为返回 `{findings:[], count:0, message:"..."}`，避免 Agent 误判命令出错。
- **Agent 报告引用不存在的 SARIF 文件**：`agent-body.md` 新增 SARIF 存在性验证指令——引用前先读 `<scan_dir>/sarif.sarif` 确认文件存在且非空。

### 特性

- **`secguard schema` 命令**（新增）：返回 5 张 Agent 可查询表（`findings`、`scan_stats`、`files`、`functions`、`security_events`）的列名、类型、约束与示例查询。Agent 不再需要猜列名（如误用 `vulnerability_type` 而非 `vuln_type`）。支持 `secguard schema`（全部表）和 `secguard schema <table>`（单表）。
- **`secguard_schema` OpenCode 工具**（新增）：`secguard schema` 的 OpenCode 工具包装，已注册到 `opencode.json` 权限列表和 Claude Code `settings.json`。
- **Agent findings 落盘强制指导**：`agent-body.md` 新增 `secguard_report` 具体调用示例（含 JSON payload 格式）和写后读回验证步骤——写完 findings 后调 `secguard_report`（无 `findings` 参数）确认 `count > 0`，失败则停止报告。

### 变更

- **stdout 是控制通道，不是数据通道**：完整数据（candidates、evidence packages）写文件，stdout 只返回摘要 + 文件路径。这是本轮修复的核心设计原则，贯穿 `scan`/`plan`/`query` 三个命令。
- **Claude Code 权限补全**：`.claude/settings.json` 新增 `Bash(secguard types *)`、`Bash(secguard db *)`、`Bash(secguard schema *)` 权限。
- **`agent-body.md` 工具调用指导**：明确区分 OpenCode 工具名（`secguard_scan`）与 bash 命令名（`secguard scan`），避免 Agent 混淆。

## [0.1.3] - 2026-08-17

安装验证后的缺陷修复（Bugfix release）。

### 修复

- **skill 缺少 YAML frontmatter**：为 `uninit` 与 `resource-leak` 两个 skill 的 `SKILL.md` 补充 YAML frontmatter（`name` / `description` / `license` / `compatibility` / `metadata`）。此前 OpenCode 因缺少 frontmatter 无法识别并加载这两个 skill，导致扫描时 agent 报 `Skill "uninit" not found`；其余 18 个 skill 均已具备 frontmatter。

## [0.1.2] - 2026-08-16

生产环境审计暴露的缺陷修复（Bugfix release）。重点解决扫描输出截断、上下文爆炸、CWE 缺口与检测器归属错误，并修复 Windows/Linux 交叉编译与发布组装流程，使 CI 发布可端到端跑通。

### 修复

- **扫描输出截断**：`secguard_scan` / `secguard_plan` 工具不再透传原始 JSON（曾导致 117KB+ 的工具输出被截断），改为只返回元数据（`scan_id`、`output_dir`、各类型候选计数）；Agent 改从 `report.md` 读取候选详情。
- **上下文爆炸**：重写 `agent-body.md` / `command-instructions.md` 的 Full/Filtered 工作流为按类型分批处理——每批只加载 1 个 skill、读取 ≤5 个源文件、写入 1 种类型的 findings，消除一次性「加载全部 skills + 读取全部源码」的模式。
- **CWE 缺口**：`crypto-misuse` 的 `VulnTypeSpec` 增加 `LegacyCWEs`（`CWE-326`/`CWE-338`），`injection` 保留 `CWE-89` 作为遗留 CWE；`AllCWEs()` 现返回 23 项（20 个规范 CWE + 3 个遗留 CWE），历史 finding 可继续写入。
- **findings 表结构未文档化**：`agent-body.md` 记录 findings 表列名（`file_path`、`line_number`，而非 `file`/`line`），避免 Agent 猜列名导致查询失败。
- **检测器函数归属错误**：`detectUndersizedKey` 按声明行所在函数（`funcLineRange`）归属 undersized-key 事件，此前所有事件都被错误归属到 `funcs[0]`。
- **CWE 单一事实来源**：`VulnTypeSpec` 新增 `CWE` 字段并派生 `AllCWEs()` / `CWEForType()` / `TypeForCWE()`；`db.SupportedFindingCWEs` 在启动时由 `planner.AllCWEs()` 注入，`report` 不再硬编码 CWE→类型映射。
- **跨扫描隔离**：`secguard scan` 的 findings 列表改为按 `scan_id` 过滤（`ListFindingsByScanID`），不再把其它扫描的 findings 混入当前输出。
- **scan_id 校验**：显式 `--output-dir` 的 basename 必须匹配 `YYYY-MM-DD_HHMMSS_xxxx` 格式（防路径穿越 / 任意 scan_id 注入）；`report` 写入 finding 前校验 `scan_id` 存在。
- **`security_events` 查询封堵**：`secguard db` 对该表的禁用改为词边界正则，覆盖 `main.security_events`、字符串字面量与 `pragma_table_info('security_events')` 等变体。

### 构建与 CI

- **zig 0.14.1 下载 URL**：修正 artifact 命名（`zig-linux-x86_64-…` → `zig-x86_64-linux-…`），旧 URL 返回 404 导致 Windows 交叉编译（进而整个发布）失败。
- **Windows 交叉编译环境**：与 `lib.sh build_target` 对齐，补充 `CGO_CFLAGS/CGO_CXXFLAGS`、本地 zig cache、`TMPDIR`、`GOFLAGS`，修复 tree-sitter-c cgo 交叉编译的 `AccessDenied`。
- **`ZIG` 未绑定变量**：`build-packages.sh` 在 `set -u` 下将 `ZIG` 初始化为空，修复 `--assemble-only` 步骤的 `ZIG: unbound variable`。
- **claude-code 源包装文件未被追踪**：`.gitignore` 把 `.claude/` 锚定为根目录 `/.claude/`，并追踪 `extension/claude-code/.claude/` 下的源包装文件，修复 CI checkout 缺失导致的 assemble 失败（`cannot stat .../commands/secguard.md`）。

### 变更

- **发布工具目录重命名**：`extension/dist/` 重命名为顶层 `release/`（构建/安装工具而非分发产物），`dist/` 保持为唯一分发输出目录；移除过时的 `deploy/` 目录，文档路径同步更新。

## [0.1.1] - 2026-08-16

部署验证后的缺陷修复（Bugfix release）。

### 修复

- **`.codeagent` 输出位置**：扫描结果现在解析到启动目录（被扫描项目），而不是 git 仓库根，避免在嵌套项目（如 `examples/c-vuln-benchmark/src`）下审计时把结果写到仓库根。
- **单次扫描单目录**：`secguard_scan` 不再预创建输出目录（改由 Go 二进制创建），并移除遗留的 `secguard_quick_scan` 工具，一次扫描只产生一个 scan 目录。
- **报告表格**：汇总/报告表增加 `Skill` 列、报告头（代码仓绝对路径 + 扫描目录）与简洁的观察项表。
- **`/secguard` 直接执行**：命令 frontmatter 不再声明 `agent:`，避免被包装成 subagent 转发后被压成纯文本，表格直接作为终端输出。
- **agent 模式**：`security-auditor` 由 `subagent` 改为 `all`，可被直接调用，也为后续按 skill 并发调度预留编排能力。
- **安装/卸载清理**：install/uninstall 会清理旧版平铺式安装（`~/.config/opencode` 下的 tools/skills/agents），避免与新扩展目录并存漂移。

## [0.1.0] - 2026-08-15

首个可部署版本（First deployable release）。

### 特性

- **20 种漏洞类型**：null-deref、buffer-overflow、memory-leak、injection、resource-leak、uninit、use-after-free、double-free、format-string、integer-overflow、race-condition、hardcoded-secret、deadlock、crypto-misuse、out-of-bounds、divide-by-zero、unchecked-return、path-traversal、sizeof-misuse、signed-compare。
- **4 层数据模型**（SQLite）：程序事实 → 语义图（调用图 / 数据流 / 控制流）→ 安全证据 → 发现。
- **22 个安全证据检测器**，基于 tree-sitter 的 C 语法解析，自注册于 `registry.go`。
- **漏斗式收敛流水线**：候选从原始线索收敛为去重后的高置信证据包，**无候选数量上限**（AI Agent 分批复核全部去重候选）。
- **跨函数图分析**：null-deref 的「到达空值源」数据流、use-after-free 的「free→use」控制流可达性。
- **多平台 AI Agent 扩展**：OpenCode 与 Claude Code 双平台（shared-core + thin-wrapper），`security-auditor` 子代理负责分类与落库。
- **报告输出**：SARIF 2.1 + Markdown 摘要 + 逐条 finding 详情。
- **基准回归门禁**：`examples/c-vuln-benchmark` 53 用例，TP=26 / FP=0 / TN=27 / FN=0（精度 100%、召回 100%）。

### 已知限制

- 依赖 **CGO**（tree-sitter 运行时与 C 语法解析器为 C 实现），因此无法用 `CGO_ENABLED=0` 纯静态构建；Linux 产物为 zig/musl 静态链接。
- 仅支持 **C**（`.c` / `.h`）；C++/Objective-C 暂未覆盖。
- 去重后的候选仍需 AI Agent 分类确认，流水线自身不产出最终 verdict。

### 本次发布前的版本一致性修复

- 统一版本号为 `0.1.0`：`internal/cli.Version` 改为 `var` 以支持 `-ldflags -X` 注入，`VERSION` 文件、构建脚本 `build_target` 均已同步。
- 修正 OpenCode 扩展层硬编码的「15 种类型 / <=30 候选上限」描述，改为以 `secguard types`（Go 二进制）为唯一权威来源。
