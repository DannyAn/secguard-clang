# 证据中心化的可验证缺陷判定体系（Evidence-Centered Verifiable Finding）

> 面向 Issue #356 的架构审计 + 目标设计（Phase 1 + Phase 2）。本文只陈述**已对源码验证**的结论，
> 每个结论都引用真实代码路径、类型、函数或测试；未验证的假设、未实施的阶段都明确标记。
> 实施（Phase 3+）被本设计显式门禁，等待评审后另行拆票。

---

## 0. 摘要与核心结论

secguard-clang 当前的"AI 研判兜底"（Independent Finding Validation，Step 5.5）通过 PR #347/#348/#349
落地于 v0.13.0。审计发现它的**独立性是"结构级信息隔离"**——验证者看不到第一轮结论，只能看到
`file/line/function/variable` 定位 + 原始函数源码；但它**仍然是同一个 LLM 的第二轮盲判重推**，
其 `validation_reasoning` 里提出的反证、守卫、跨函数事实**没有任何机器核对**。

`extension/shared/command-instructions.md` 自己写明了这一点：

> "The final free-form judgment is still done by the SAME AI agent (the
> security-auditor subagent's own LLM) as it classifies candidates — there is NO
> separate or customer-configured LLM anywhere in the pipeline."
> —— `extension/shared/command-instructions.md:952-955`

因此，本设计要解决的不是"再增加一个兜底 Agent"，而是把判定从"**AI 自己下结论**"演进为
"**AI 构建声明（Claim）+ 机器检查声明（Verifier）+ 可追溯裁决（Adjudication）**"。四个核心结论：

1. **盲判 ≠ 独立**。当前只实现了 issue §2.2 三者（认知独立 / 事实独立 / 信息隔离）中的**信息隔离**，
   且用"全盲"一刀切——代价是验证者丢失了 SGRE 已经持有的权威程序事实（类型布局、宏体、跨函数调用、
   数据流），只能靠模型先验。盲判应是防锚定手段，不应是独立验证的唯一架构基础。

2. **VerdictFact 已经是 proto-Claim**。`planner.VulnTypeSpec.BuildVerdictFacts`
   （`sgre/internal/planner/registry.go:48-59`）已经让管线把"决定性事实"算成结构化
   `{token, detail(含 provenance file:line)}`——例如"callee 是否返回 NULL""guard 是否支配""除数区间"。
   但它目前只**渲染成文本给 LLM 读**（`## Verdict Facts`），不是可机器检查的结构化声明。
   这就是 Claim 模型最自然的起点。

3. **SGRE 已经拥有可复用的确定性证明引擎**。四类证明（CFG must 数据流 / 区间常量折叠 / 字面量 /
   类型固有）在 `AI_JUDGMENT_BOUNDARY.md` 和 `zz_ai_judgment_boundary_test.go` 里被机器守卫锁定；
   11 个 `ProofRegistrar` 过滤器各自声明证明类。验证内核**应复用这些引擎**，而不是重建第二套 SGRE。

4. **真正的缺口**是：LLM 提交的结论（尤其 `rejected` 所依赖的反证）**从不被机器核对**。一个幻觉的
   `"a.c:2 有 guard"` 会原样落进 `validation_reasoning` 并把一个真实缺陷判成 `rejected`，或者反过来把
   误报判成 `confirmed`——门禁（`gateFindingsForExport`）只相信这个字符串字段，不检查它是否为真。

---

## Part 1 当前体系架构审计（Phase 1）

### 1.1 当前判定模型：三层 verdict，一条导出门禁

`findings` 表的判定字段是三层正交状态（`sgre/internal/db/entities.go:277-319`）：

| 层 | 字段 | 写入路径 | 语义 |
|---|---|---|---|
| 第一轮 | `status` | `auto-confirmed`（管线证明）/ `confirmed` / `dismissed`（AI 分类） | 机器或 AI 的首判 |
| 第二轮（机器复核） | `review_status` | `report --list-auto-confirmed` + `--review-json` | 只复核 `auto-confirmed` 子集（Step 5.5 的机器前提复核） |
| 第三轮（独立验证） | `validation_status` / `validation_reasoning` | `report --list-validation` + `--validate-json` | 复核**每个** confirmed finding（机器 + AI） |

裁决逻辑在 `Finding.FinalStatus()`（`entities.go:106-123`）：`review_status` 优先，`needs_more_evidence`
回退到 `status`，最终只有 `confirmed` / `dismissed` 二元。

导出门禁在 `runReportAudit` → `gateFindingsForExport`（`sgre/internal/cli/report_audit.go:438-459`）：

- `legacy`：不设门禁，返回预验证的 confirmed 集（历史行为）。
- `balanced` / `strict`：只导出 `validation_status == "confirmed"` 的行；`rejected` 记为
  `validation_rejected`，其余（`""` / `uncertain` / `needs_evidence` / `review_error`）记为 `deferred`。
- **审计发现**：`balanced` 与 `strict` 在 confirmed 导出集上**完全相同**，差别只在 deferred 通道的呈现
  （PR #347 body 自承的遗留项）。

`validation_status` 的五值词表在 `entities.go:65-71`：`confirmed` / `rejected` / `uncertain` /
`needs_evidence` / `review_error`（以及 `""` = 未验证）。

### 1.2 #344 / #347 / #348 / #349 实现审计（逐条对照）

**#344（issue，无代码）** —— 定义了目标与三分层纪律：sgre 机器 `auto-confirm` → **AI 浅研判**
（按管线证据判，issue 自承"存在误报，甚至 50% 以上"）→ **AI 深研判**（"撇开我们预先提供的各种证据"，
对前两层的最终结果做兜底）。这是 `validation_status` 阶段的语义来源。

**#347（commit `0afc101`）** —— 落地机制。新增 `findings.validation_status` / `validation_reasoning`
（additive migration，`ensureColumn`，旧行读作"未验证"）、`UpdateFindingValidation` /
`ListConfirmedForValidation`（`sgre/internal/db/crud_findings.go:328-381`）、
`--list-validation` / `--validate-json` / `--audit --output-mode strict|balanced|legacy`、
`secguard_validate.ts` MCP 工具、`command-instructions.md` Step 5.5 重写。**body 自承的局限**：
"TP/FP precision/recall measurement on production samples is not yet included"（延到 Phase 5）；
`balanced`≡`strict`。

**#348（commit `221cc92`）** —— 结构级独立。验证 bundle 从"带 summary/reasoning/hint/facts/snippet"降为
**只带 location 身份 + 原始源码**（`runReportListValidation`，`sgre/internal/cli/report_list.go:121-153`）。
移除字段对机器/AI 两个 origin 一律生效：`summary` / `reasoning` / `hint` / `facts` / `suspicion` /
`evidence` / `confidence`。新增 `report.SourceSpanText`（`sgre/internal/report/snippet.go:311-320`）与
`validationSource` 帮手。三个闭环测试证明"rejected → strict 排除"链路是确定性的：
`TestReportCmd_ListValidationIndependent`、`TestReportCmd_ListValidationSourceExposesGuard`、
`TestReportCmd_ValidationClosedLoop`（`sgre/internal/cli/validation_test.go:191-475`）。
body 原文："唯一的非确定性环节是 LLM 判断本身……围绕它的输入独立性、反证可见性、门禁导出全部是
确定性、可机检的"——**这恰好承认了：验证结论本身没有被机器检查**。

**#349（commit `d8c47f1`）** —— Code Context 统一。`ContextLines` 15→20；新增
`const MaxFunctionContextLines = 60`（`snippet.go:45`）与 `SourceFunctionText`（≤60 行才内嵌完整函数，
否则回退 ±20 局部窗口，`snippet.go:327-332`）。candidates 与 validation bundle 共用同一 L2 策略。

### 1.3 盲判机制有效性分析

issue §2.2 要求区分三个概念，审计结论如下：

| 概念 | 当前实现 | 评估 |
|---|---|---|
| 认知独立（不被前序 confirmed 锚定） | ✅ `--list-validation` 不给出任何前序结论 | 达成 |
| 事实独立（能重新获取并检查程序事实） | ⚠️ 只能拿到"源码文本"，**丢失** SGRE 已解析的类型/宏/跨函数/数据流事实 | 部分达成——验证者被迫用模型先验重建 SGRE 已知事实 |
| 信息隔离（某阶段不接触前序结论） | ✅ 结构级剥离 | 达成，但被当成了"独立"的全部 |

关键问题（issue §2.2 第 4 问"全盲是否导致验证者缺少重要 SGRE 程序事实"）：**是**。
`runReportListValidation` 的每行只有 `source`（`SourceFunctionText` 或 ±20 窗口）。对于

- 跨函数调用（`p = f(); p->x`，`f` 在别的文件返回 NULL）、
- 头文件宏（`SAFE_FREE(p)` 语义不可见）、
- 结构体布局（成员数组容量在别处 typedef）、

全盲验证者**物理上拿不到** SGRE 已算好的事实，只能靠 `secguard def` 兜底或放弃 → 写出 `needs_evidence` /
`uncertain`，或更糟——用模型先验猜。issue §5 的"分阶段信息披露"（先独立分析 → 按需取 SGRE 事实 →
前序结论对照 → 反证验证 → 机器验证）正是针对此缺陷的正确方向，当前实现只有第一步。

### 1.4 CodeContext 能力分析

分层上下文模型（`sgre/internal/report/snippet.go`）：

- **L1 局部窗口**：`CandidateContextLines = 20`（±20），候选/复核/验证共用。
- **L2 完整函数**：`MaxFunctionContextLines = 60`，`SourceFunctionText` 只在此预算内内嵌整函数。
- **source→sink span 拓宽**：`markdown.go` 里对决定性源行做 span 拓宽（Reason 字段可追溯）。

验证 bundle 走 `validationSource`（`report_list.go:164-179`）→ `SourceFunctionText`（≤60）→ 否则
`SourceWindowText`（±20）。`TestReportCmd_ListValidationLargeFunctionFallsBack`
（`validation_test.go:482-543`）证明了大函数不会整段倾倒。

**缺口**：±20 + ≤60 的预算本质上是 token 成本上限，不是"事实完整性"。跨函数的 caller/callee 契约、
第三方头文件、宏体、结构布局都落在这两层之外（PR #349 body 自承"仍靠 `secguard def` 或定向源码读取"）。
issue §2.3 的"按需获取程序事实"——数据流上下游、控制流关系、类型/宏定义、结构体布局——当前没有
结构化的按需通道，只能靠 AI 自由调用 `secguard def` / 读文件，**每次调用不可审计、不可复用**。

### 1.5 SGRE 程序事实与证明能力清单

这是"Independent Verification Kernel 能复用什么"的底账。逐项已核对：

**（a）确定性证明四类 + 机器守卫**（`sgre/internal/planner/zz_ai_judgment_boundary_test.go`）：
`cfg-must-dataflow` / `interval-or-const-fold` / `literal` / `type-inherent`。
`TestConfirmedTierPolicy` 锁定静态 confirmed 集合（registry 的 `CategoryConfidence` / `DefaultSuspicion`），
`TestDynamicConfirmedUpgradesRegistered` 锁定 11 个可升级 confirmed 的过滤器及其声明证明类
（`confirmedUpgraders` map，`zz_ai_judgment_boundary_test.go:155-167`）：
`NullableSourceFilter`、`LifetimeFilter`、`DoubleFreeFilter`、`TaintSourceFilter`、`RangeFilter`、
`RangeOOBFilter`、`ReturnCheckFilter`、`LockOrderFilter`、`SharedAccessFilter`、`DefiniteInitFilter`、
`HardcodedSecretProofFilter`。

> ⚠️ **小审计发现（次要）**：`AI_JUDGMENT_BOUNDARY.md:98-101` 说"当前 12 个"并把 `LeakProofFilter`
> 列入；但 `TestDynamicConfirmedUpgradesRegistered` 的黄金清单只有 11 个。已核实原因：`LeakProofFilter`
> 仍出现在 `instantiateFilterByName` 里，但它的 `DeclaredProofs()` 返回 nil——"definite leak" 证明被发现
> 不可靠后已**不再升级 confirmed**。结论是 `AI_JUDGMENT_BOUNDARY.md` 的"12 个"清单过期，机器守卫（11 个）
> 才是权威，建议后续把文档同步为 11 个。

**（b）可复用数据流/区间引擎**（这些是验证内核**不应重建**的现成引擎，均已在内存中可用）：
- reaching-sources 单调格（gen/kill/copy，may + must 双格）——`sgre/internal/planner/null_flow.go`
  （`flowAnalyzer` / `flowResult.reaching` / `reachingAtExit` / `mustReachingAt` / `reachingDefinite`）
  与 `sgre/internal/planner/null_flow_dataflow.go`（`runDataflow` 并集 join、`runMustDataflow` 交集 join、
  边级 guard kill 的 `buildGuardModel`）。
- 前向整数区间分析——`sgre/internal/planner/range_flow.go`（`runRangeDataflow`，hull join + widening，
  `interval{lo,hi}`、`foldConstExpr`）与 `range_guard.go`（`refineForGuard` 边级 guard 收紧）。
- 语句级 CFG——`sgre/internal/graph/control_flow.go` 的 `BuildStmtCFG`、`Reaches` / `ReachesAvoiding` /
  `NodeAt` / `NodeAtColumn`（path-sensitive `TrueSuccs`/`FalseSuccs`，goto/label、switch、`#ifdef` 备选、
  迭代宏建模）。
- 图边类型——`graph_edges.edge_type`（`CALL` / `DATA_FLOW` / `OWNERSHIP_TRANSFER` / `RELEASE` /
  `ALIAS` / `PARAM_BINDING` / `RETURN` / `LOCK_ORDER` / `GLOBAL_ACCESS` / `ADDR_TAKEN`，共 10 种）。

> **关键缺口（验证内核要新建的部分）**：上述证明引擎是 **per-scan 内存内、瞬态**的——只存在于
> `planner.Plan` 运行期间，持久化下来的是 findings / evidence JSON，而不是一个稳定、可查询的事实层。
> 验证内核的主要工程量不是重写分析，而是为这些瞬态证明建一个**持久化、可查询的投影**（见 2.5）。

**（c）声明事实 census**——`sgre/internal/repofacts`（typedef 别名、对象式宏、struct/union 布局、
文件作用域数组，键控于 struct tag / typedef 别名）。注意：类型布局 `layoutProvenance` 目前恒为
`assumed_default_abi`（packed/bitfield/匿名聚合/跨 TU 冲突会降级为 `Unknown`），**降级路径上不允许
confirmed**——验证内核使用布局事实时同样必须把 `assumed_default_abi` 当作"假设"，不能当作证明。

**（d）VerdictFact（Evidence Contract v2 钩子）**——`planner.VerdictFact{Token, Detail}`
（`sgre/internal/planner/evidence_package.go:218-233`），每类型由 `VulnTypeSpec.BuildVerdictFacts`
生成（`registry.go:48-59`），`Detail` 带 `file:line` provenance。这是本设计 Claim 模型的直接原料。
配套的 `planner.Candidate`（`filter.go`）本身就是一台"机器可检查事实载体"——`HasDefiniteNull` /
`SuspicionLevel` / `Array/Index/Size` / `StructType/AllocSize/FieldOffset/FieldSize` / `DivisorInterval` /
`NullOriginTier` / `InitWrite` / `LeakEscapeKind` 等确定性字段已被序列化进 evidence JSON，验证内核可据此
重新核对 Layer-1/2 事实。

**（e）探测器面**——`sgre/internal/evidence/registry.go` 注册 44 个 detector（并发运行），产出约 35 种
`security_events`（`NULL_VALUE` / `DEREFERENCE` / `BUFFER_ACCESS` / `NULL_GUARD` 等）。

### 1.6 当前能/不能机器检查的内容

| 能力 | 现状 |
|---|---|
| `--validate-json` 词表/格式校验 | ✅ 确定性（`runReportValidateJSON`，`report_review.go:346-444`；`TestReportCmd_ValidateJSONRejectsBadVocab`） |
| 只允许 confirmed 行被验证 | ✅ 确定性（`TestReportCmd_ValidateJSONRejectsNonConfirmed`） |
| 验证 bundle 不泄漏前序结论 | ✅ 确定性（`TestReportCmd_ListValidationIndependent`） |
| 反证可见（guard 内嵌进 source） | ✅ 确定性（`TestReportCmd_ListValidationSourceExposesGuard`） |
| 导出门禁（rejected → strict 排除） | ✅ 确定性（`TestReportCmd_ValidationClosedLoop`） |
| 第一轮 `auto-confirmed` 的证明 | ✅ 机器（四类证明，但只是**首判**，不是对 LLM 结论的核对） |
| **LLM 的 `validation_reasoning` 是否真实** | ❌ **无任何机器核对** |
| **Claim 约束是否满足**（如"偏移 < 容量"） | ❌ 无 Claim 模型，无约束验证 |
| **LLM 幻觉的 file:line / 变量 / 函数引用** | ❌ 无事实引用验证 |

第 1.6 节最后三行就是本设计的核心动因：**门禁信任一个从未被检查的字符串字段**。

### 1.7 审计结论

1. **无 Claim / Proof Obligation 模型**：验证者输出自由文本 verdict，而非可拆解、可独立检查的声明。
2. **无独立机器 Verifier**：LLM 结论（尤其反证）不被核对；"独立"退化为"结构级盲判"。
3. **术语过载**："Step 5.5" 在 `agent-body.md:661-680`（auto-confirmed 的 `--review-json` 复核）与
   `command-instructions.md:967-1034`（全量 `--validate-json` 门禁）指两件不同的事，易误导。
4. **默认无门禁**：`secguard_report.ts` 的 `output_mode` 默认 `legacy`；`strict` 依赖编排器显式传参。
5. **无 TP/FP 评估基线**：PR #347 明确把 precision/recall 延到 Phase 5，issue §10.2/§11.3 要求的
   对照实验尚未开始。
6. **文档与机器守卫漂移**（次要）：`AI_JUDGMENT_BOUNDARY.md` 把已不升级的 `LeakProofFilter` 仍列在
   confirmed 过滤器清单里（实为 11 个），文档需同步。

---

## Part 2 目标架构设计（Phase 2）

### 2.1 目标架构

沿用 issue §4 的能力模型，但明确约束：**不新增 AI Agent、不新增数据库、不重复建图/建事实**。
逻辑链路：

```
Source → SGRE 事实提取（已有：indexer/graph/evidence/planner/repofacts）
       → Evidence & Claim 模型（新增：findings 表扩展 + claim 审计表）
       → AI 推理与证据获取（复用 security-auditor + 受控信息披露 + 按需证据请求）
       → Independent Verification Kernel（新增：Go，确定性，无 LLM，复用 SGRE 引擎）
       → Evidence-Based Adjudication（新增：可追溯、可配置、可测试的裁决规则）
       → Proof-Carrying Finding / result.sarif / 审计产物（扩展）
```

三个阶段各自的职责边界（issue §3）：

- **AI**：建假设 → 提 Claim → 引用程序事实 → 拆 Verification Obligations → 提支持证据与反证 →
  按验证反馈修正。**不得**自行把 Claim 标成"形式化通过"。
- **Verifier**：检查 Fact 是否存在、源码位置/节点身份、程序关系、约束是否满足、声明是否与权威
  SGRE 事实一致。**不**调用 LLM 决定结论，**不**相信 AI 自报的 VERIFIED，**不**把缺失事实解释为成立。
- **Adjudication**：综合 SGRE 原始结果 + AI Claim + 结构化证据 + 反证 + 机器验证结果 + 未解决假设。

### 2.2 Claim Schema（数据模型）

目标：**兼容旧产物**、支持多 Claim、多 Obligations、支持证据/反证、支持 UNKNOWN、支持版本与快照、
支持验证历史。逻辑字段（issue §4.2 的审计后落地）：

```
finding_id, claim_id, claim_type, detector_id, vulnerability_type,
source_snapshot { repo_commit, file_sha, sgre_version, detector_version },
target { file, function, line, column, variable },
program_entities [ { entity_kind, entity_id, role } ],   // 指向 SGRE 权威事实，而非自由文本
preconditions [], postconditions [],
supporting_evidence [ { fact_ref, provenance } ],        // 引用 VerdictFact / graph 边 / repofacts
counterevidence [ { claim, fact_ref?, status } ],
verification_obligations [ obligation ],                 // 见 2.3
assumptions [], verification_scope { modeled, unmodeled },
versions [ { schema_version, rule_version, verifier_version, ts, result } ]
```

**存储建议（不破坏现有四层模型）**：在 `findings` 表**加列**存一份紧凑的 claim JSON（或独立
`finding_claims` 子表，键 `finding_id`），**不复用** `validation_reasoning` 自由文本字段承载结构化声明；
`validation_status` 继续作为对外裁决状态，新增的 claim/verification 结果作为**审计产物独立保存**（Shadow Mode）。

**关键原则**：`program_entities` / `supporting_evidence` 必须指向 **SGRE 已解析的权威事实**
（graph 节点/边、VerdictFact、repofacts census），而不是 AI 手写的 file:line 字符串——这样才能被
Verifier 重新获取并核对。AI 手写引用只作为"待核对的候选引用"，不能当事实。

### 2.3 Verification Obligations（验证义务拆解）

每类漏洞有义务模板（issue §3.2）。以 buffer-overflow 为例：

| 义务 | 检查对象 | 权威事实来源 | 通过条件 | 反证条件 | 未知条件 |
|---|---|---|---|---|---|
| OBJECT_IDENTIFIED | 目标内存对象 | `variables` / repofacts | 对象身份解析成功 | 对象不存在 | 别名无法解析 |
| OBJECT_BOUNDARY_KNOWN | 容量 | repofacts 数组/分配容量 | 容量符号/常量已知 | — | 容量符号外部定义 |
| ACCESS_SIZE_KNOWN | 访问长度 | `BUFFER_ACCESS` 事件 | 长度可判定 | — | 长度依赖运行时 |
| OFFSET_CONSTRAINED | 偏移 | `RangeFilter`/`RangeOOBFilter` 区间 | 区间与容量可比 | 区间 ⊇ 容量 | 区间未知 |
| ACCESS_PATH_REACHABLE | 路径 | `BuildStmtCFG`/`Reaches` | 路径可达 | 死代码 | 入口不可证 |
| BOUNDARY_VIOLATION_POSSIBLE | 越界 | 区间 ⊓ 容量 | lo ≥ 容量（常量） | 全区间 < 容量 | may（部分路径） |

null-deref 的义务则映射到现有 `NullableSourceFilter` 的 must 数据流（`has_definite_null`）与
`computeRetNullable` 的跨函数返回空传播。

**每个义务必须带**：检查对象、权威事实来源、验证规则、通过/反证/未知条件。**部分义务通过 ≠ 缺陷成立**；
一条义务被反证 ≠ 其它义务自动失效（issue §4.2）。

### 2.4 信息披露策略（受控，取代一刀切全盲）

issue §5.3 要求用实验选策略，本设计在实验前先定"披露是分阶段的"，并把全盲降为**阶段之一**而非全部：

- **Phase A — Independent Hypothesis**：只给 finding 身份 + 漏洞类型 + 原始源码 + 最小定位。
  （即当前 `--list-validation` 的盲判，保留其防锚定价值。）
- **Phase B — Evidence Enrichment**：按需获取 SGRE 事实（repofacts / graph / CFG / DFG / 调用关系 /
  类型 / 宏 / 相关函数），每项**可追溯来源**。这是当前缺失的一环。
- **Phase C — Evidence Reconciliation**：允许查看前序 machine/triage 结论做交叉核对，识别矛盾与遗漏；
  **不得**因前序 confirmed 默认成立、不得因 rejected 放弃独立验证。
- **Phase D — Counterexample Search**：针对当前 Claim 主动搜索反证，产出**可追溯程序证据或明确的
  未覆盖范围**（"未发现反证"四个字不算完成）。
- **Phase E — Claim Submission**：输出结构化 Claim + Obligations，交给 Verifier。

约束（issue §4.3 + LLM-Guided Evidence Acquisition）：LLM 可提**结构化、可审计、可缓存、有预算**的
证据请求，SGRE 先查缓存/事实库再按需推导，超出能力返回"不支持"；区分"证据不存在 / 范围未发现 /
能力不支持 / 超时 / 错误"；设置请求次数、Token、计算时间预算，**禁止无界 Agent 循环**；
不同 LLM 可提不同证据需求，但最终裁决必须走统一 Claim Schema / Obligations / 可信规则。

### 2.5 Independent Verification Kernel（独立验证内核）

Go 实现，无 LLM，小而明确（issue §9"避免演变成第二套完整 SGRE"）。职责清单：

1. **Claim Schema 校验**：词表、必填字段、引用格式。
2. **源码快照校验**：file hash 与 scan 快照一致，源码变更后旧 Claim 失效。
3. **程序事实验证**：`program_entities` / `supporting_evidence` 引用的实体在 SGRE 事实库中存在。
4. **证据引用验证**：file:line 引用落在真实源文件且语句匹配（复用 `SourceLineText` /
   `globalSourceLineCache`），变量/函数名在 `variables`/`functions` 中存在。
5. **程序约束验证**：把 Claim 的约束翻译成对**现有引擎**的查询——CFG `Reaches`、reaching-sources、
   区间分析、repofacts 布局——而非重写分析。
6. **Obligations 执行**：逐义务求值，产出通过/反证/未知/不支持/错误。
7. **反证检查**：对 AI 提交的反证同样做事实核对（反证引用的 guard 行是否真的存在且支配 sink）。
8. **形式化后端调度（可选，P2+）**：SMT 求解器，正确处理 SAT / UNSAT / UNKNOWN / 超时。
9. **可审计验证结果输出**：确定性、幂等、可重复、版本绑定。

**独立性硬约束**（issue §4.4）：不调用 LLM 决定结论、不相信 AI 自报 VERIFIED、不依赖自由文本推理、
不修改原始 Finding、不把缺失事实解释为成立、不强行确认自身无法判断的问题。**验证器应从权威 SGRE
数据源重新获取事实，而不是只检查 AI 提交的事实副本。**

复用清单见 1.5（b）：`BuildStmtCFG`+`Reaches(Avoiding)`+`NodeAt(Column)`、`runDataflow`/
`runMustDataflow`（may+must reaching-sources）、`runRangeDataflow`+`refineForGuard`（区间+widening+
guard 收紧）、repofacts census、`ProofClass`/`ProofRegistrar` 纪律。**验证内核要新建的核心工程**是把这些
per-scan 瞬态证明落成**稳定、持久、可查询的事实投影**（今天只能通过 findings/evidence JSON 间接恢复），
并在此基础上做 1–9 的核对——而不是重写分析引擎。

**P0 不引入 SMT Solver**，但必须证明验证器检查的是"真实程序性质"，而非"JSON 格式 + 行号"
（issue §10.4）——即至少实现 5（程序约束验证）对 null-deref/buffer-overflow 的真实约束核对
（如"claim 声称该 deref 无 NULL 来源可达"，验证器用 `runDataflow` 重跑一遍核对，而不是读 AI 的结论）。

### 2.6 验证语义（Verification Semantics）

与现有 `validation_status` **分离**，不破坏原状态模型（issue §6.1）：

| 状态 | 含义 |
|---|---|
| `VERIFIED` | 该 Claim 要求的全部义务通过 |
| `REFUTED` | 存在有效反证，至少一条必要条件被推翻 |
| `UNKNOWN` | 证据不足，无法完成判断 |
| `UNSUPPORTED` | 当前验证系统不支持该性质 |
| `ERROR` | 验证过程异常 |

验证强度（issue §6.2，**不是未校准的概率/置信度**）：
`FACT_CHECKED`（事实已查）< `CONSTRAINT_CHECKED`（约束已查）< `SOLVER_CHECKED`（求解器已证）<
`LLM_REASONED`（仅模型推理支撑，**不算机器验证**）。

存在性 vs 全称性（issue §6.3）必须显式记录：证明"存在一条越界可达路径" ≠ 证明"所有路径都不越界"；
UNSAT 只能在明确的建模假设与验证范围内解释；验证器记录验证对象/范围/路径假设/环境假设/求解边界/
未建模行为，**不得把局部结果放大为全程序证明**。

### 2.7 最终裁决（Evidence-Based Adjudication）

裁决综合：SGRE 原始检测 + AI Claim + 结构化支持证据 + 反证 + 机器验证结果 + 适用范围与未解决假设
（issue §4.5）。规则可追溯、可测试、可配置：

- `VERIFIED` + 无未解决假设 → 进入 confirmed 导出（带验证强度标注）。
- `REFUTED` → rejected（反证可追溯）。
- `UNKNOWN` / `UNSUPPORTED` → **不得**自动转 rejected，进入 deferred/needs_evidence。
- `LLM_REASONED` 单独只能作参考，**不能**等同于机器 VERIFIED。

裁决不得用一次 LLM confirmed 覆盖全部前序状态；不得把 VERIFIED 当"整个程序绝对安全"。

### 2.8 兼容性与迁移（Shadow Mode）

issue §10.6 的硬要求：**新机制初期旁路运行，不改变生产结果**。

- 保留：现有 `findings` / `validation_status` / `strict` 门禁 / 原始 SARIF / 审计记录。
- 新增：Claim 与 Verification Result **独立保存**，通过 `finding_id` 关联，不动 `findings` 主裁决字段。
- 在取得充分对照数据前，**不修改生产过滤策略**（issue 禁止事项 13）。
- 新 CLI 入口建议：`secguard verify <scan-id>`（读 Claim、跑 Verifier、写旁路结果）与
  `secguard report --audit --output-mode strict --verification`（可选叠加，默认关闭）。
- 多平台：Go 端统一 Claim Schema + Verifier + MCP 契约；平台只负责 AI 推理与工具调用，不新增重复
  Skill/Agent。Schema/MCP/Skill/Persona 改动必须过 `release/check-extension-consistency.py`。

---

## Part 3 P0 实施计划（Phase 3 概览，实施前需评审）

按 issue §7 的 P0/P1/P2/P3 顺序，P0 不碰 SMT：

- **P0 — 结构化声明与独立证据检查**：Claim Schema、Fact Provenance、Verification Obligations、
  独立 Fact Verifier、证据一致性检查、版本/快照绑定、Shadow Mode、审计产物、自动化测试。
- **P1 — 规则级约束验证**：优先 null-deref / buffer-overflow / divide-by-zero / out-of-bounds，
  复用现有 CFG/DFG/区间/repofacts 做确定性验证。
- **P2 — SMT Solver**：Z3 / CVC5，整数范围、算术约束、数组边界、指针偏移、路径约束；正确处理
  SAT/UNSAT/UNKNOWN/超时；SAT 模型需再验证真实路径可行性。
- **P3 — 成熟工具集成**：CBMC / Frama-C / ACSL / WP，需证明对现有 C 代码有实际价值，**不**破坏
  "无需完整编译即可扫描"的能力。

首批验证场景（issue §10.5）取 null-deref 与 buffer-overflow，每个至少含：正确 Claim、错误 Claim、
有效反证、缺失事实、复杂路径、真实 TP 样本、真实 FP 样本。若现有 SGRE 能力不足，**不得用 AI 推理文本
伪装成机器验证**。

数据一致性（issue §9）：所有 Claim/验证结果绑定 `repo commit` / `source file hash` / `sgre version` /
`detector version` / `analysis snapshot` / `claim schema version` / `verification rule version` /
`verifier version`；源码变更后旧 Claim 不得直接套用；验证结果可重复、确定性、幂等、可版本失效、可追溯。
Verifier 自身是安全关键组件，需单元/属性/对抗/边界/反例测试 + 与人工标注对照（issue §9）。

---

## Part 4 验收对照（issue §11 的映射）

本文档覆盖 Phase 1（审计）+ Phase 2（设计），对应 issue §11.1"架构正确性"与 §11.2"验证能力"的
设计侧条目；§11.3"AI 兜底有效性"、§11.4"兼容性"、§11.5"性能"需在 P0 实现 + 真实样本对照
（Phase 4）后以**实测数据**验证。当前尚未开始，如实标记为未完成，不虚报。

- 验收 11.1：本设计承诺不新增兜底 Agent（2.1）、完整审计 #344/347/348（1.2）、盲判经对照评估（1.3/2.4）、
  AI 推理与独立验证职责明确（2.1）、Claim Schema 有数据契约（2.2）、Obligations 可独立检查（2.3）、
  Verifier 能拒绝错误 Claim（2.5）、结果可追溯（2.2/2.9 数据一致性）、无"LLM 推理伪装成形式化证明"（2.6）。
- 验收 11.2：发现虚构 AST 节点 / 错误引用 / 错误控制流 / 无效数据流 / 版本不匹配 / 检查真实约束 /
  缺事实 Claim / 五态输出 / 可重复执行——均由 Verifier 职责清单（2.5）覆盖，P0 落地后以测试兑现。

---

## 附：本审计引用的关键代码位置

- 三层 verdict 模型 / `validation_status` 五值：`sgre/internal/db/entities.go:41-123, 277-319`
- 导出门禁 `gateFindingsForExport`：`sgre/internal/cli/report_audit.go:438-459`
- 验证清单（结构独立）`runReportListValidation` / `validationSource`：`sgre/internal/cli/report_list.go:121-189`
- 验证持久化 `runReportValidateJSON`：`sgre/internal/cli/report_review.go:346-444`
- 验证 CRUD：`sgre/internal/db/crud_findings.go:328-381`
- CodeContext 分层：`sgre/internal/report/snippet.go:13-62, 296-332`
- Step 5.5 提示词：`extension/shared/command-instructions.md:940-1034`
- 确定性证明四类 + 11 个 ProofRegistrar filter：`sgre/internal/planner/zz_ai_judgment_boundary_test.go:144-219`
- 静态 confirmed 黄金清单：`sgre/internal/planner/zz_ai_judgment_boundary_test.go:24-59`
- VerdictFact / BuildVerdictFacts：`sgre/internal/planner/evidence_package.go:218-233`、`registry.go:48-59`
- 闭环确定性测试：`sgre/internal/cli/validation_test.go:16-543`
