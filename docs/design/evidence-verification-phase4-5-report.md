# Evidence-Based Verification — Phase 4 真实样本验证 + Phase 5 演进规划

> Issue #356 的 Phase 4（真实样本验证）与 Phase 5（演进规划）报告。基于两个生产仓库
> `cJSON` / `redis` 的真实扫描与验证内核实测，如实记录已证明的结论与仍未覆盖的能力边界。

---

## Phase 4：真实样本验证

### 4.1 样本与基线

| 仓库 | 规模 | 候选（收敛后） | auto-confirmed（机器证明） |
|---|---|---|---|
| cJSON | 5 文件 / 157 函数 / 5.3k LOC | 115 | 1 |
| redis | 231 文件 / 6013 函数 / 219k LOC | 4388 | 35 |

auto-confirmed 的 redis 类型分布：uninit 20、use-after-free 5、divide-by-zero 3、
hardcoded-secret 2、format-string 2、buffer-overflow 2、out-of-bounds 1。

### 4.2 验证内核实测（Shadow Mode，`secguard verify --scan-id`）

| 仓库 | 验证结果 | 耗时 |
|---|---|---|
| cJSON | 1 条 auto-confirmed → **REFUTED（误报）** | 0.09s |
| redis | 35 条 auto-confirmed → 35 VERIFIED（fact 级） | 0.07s |

### 4.3 抓到的一个真实 auto-confirm 误报（cJSON）

`print_string_ptr`（cJSON.c）中：

```c
const unsigned char *input_pointer = NULL;          // 956 — NULL 源
...
for (input_pointer = input; *input_pointer; input_pointer++)  // 982
```

机器首判给出 `null@cfg-proof`：声称「NULL 赋值在 956 行、在 982 行被解引用，中间无重赋值」。
但 982 行的 **for-init `input_pointer = input` 把指针重赋值为 `input`**，因此 `*input_pointer`
解引用的是已被 969 行 guard 保护的非空 `input`，而不是 956 行的 NULL。**这是机器首判的误报**，
验证内核的 `null_reachability` 检查（把 `v = x` 重赋值当 kill）正确判为 `REFUTED`。

这证明了「证据驱动 + 机器可检查」的核心价值：**验证器能独立发现 SGRE 自身 auto-confirm 的误报**，
而不是重复第一轮结论。

### 4.4 性能成本

- 验证内核为旁路只读，redis 35 条 finding 验证 < 0.1s，对整体扫描无可见开销。
- 复用持久化 `security_events` + 语句级 CFG，无重复建图/扫描。

### 4.5 诚实的能力边界

1. **本次只覆盖 auto-confirmed（机器首判）子集**。redis 的 4388 条 `suspected`/`possible` 候选
   仍需 AI 研判（本项目无 LLM 可调用），未纳入本次对照。
2. **TP/FP 精度/召回未做全量人工标注**。上述 cJSON 误报是验证器抓到的具体证据；redis 35 条的
   fact 级验证通过 ≠ 语义级 TP/FP 确认，逐条语义确认需人工标注样本（issue §11.3 的完整要求）。
3. `null_reachability` 已升级为 **CFG 路径敏感 kill**（复用 `ReachesAvoiding`；issue #367 修复）：
   条件分支内的重赋值不再被当作必然 kill。完整 copy/kill 数据流（跨别名 kill）仍属后续 P1 剩余。
4. SMT 求解器（P2）与 CBMC/Frama-C（P3）**已判定不做**（见 Phase 5 表）。

---

## Phase 5：后续演进规划

| 阶段 | 内容 | 状态 |
|---|---|---|
| P0 | Claim Schema + 独立 Fact/Constraint Verifier + Shadow Mode | ✅ 已交付（#360/#364） |
| P1（首项） | guard 支配性约束 | ✅ 已交付（#363） |
| P1（数据流） | null-source 可达性约束 | ✅ 已交付（#365；#367 升级为 CFG 路径敏感） |
| P1（剩余） | 完整 copy/kill 数据流、buffer-overflow 符号区间（复用 `runDataflow`/`runRangeDataflow`，把 per-scan 瞬态证明落成可查询事实层） | ⬜ 待做 |
| P2 | ~~SMT 求解器（Z3/CVC5）~~ | ❌ **已判定不做**（2026-12，issue #356 评论最终结论） |
| P3 | ~~CBMC / Frama-C / ACSL / WP 集成~~ | ❌ **已判定不做**（同上） |
| Phase 4 完整 | 带人工标注的 TP/FP precision/recall 对照（含 suspected/possible 全量） | ⬜ 待做（需标注样本） |
| AI 闭环 | claim 提交入口（MCP 工具 + 指令）、stance 方向语义、验证结果持久化 | ✅ 已交付（#367） |

### P2 / P3 判定结论（最终决策：不做）

**P2（SMT）不做**：secguard 事实来自 tree-sitter 语法 AST（`internal/parser`），不是语义 C 前端。
SMT 需要精确的内存模型 / 整型提升 / UB / 指针别名语义，在语法 AST 上自建必然 unsound——issue §7 P2
自己就写明「SAT 模型需进一步验证真实路径可行性」，即求解器模型可能与真实执行路径不符。此外 Z3/CVC5
是 CGO 重型依赖，会破坏 5 平台 musl-static 单二进制发布；且现有 `range_flow.go` 区间分析 +
`RangeOOBFilter`/`RangeFilter` 已覆盖 SMT 要解决的实用情形（常量索引越界、除数恒零区间）。一个 unsound
的「已证明」比不证明更危险。

**P3（CBMC/Frama-C）不做**：需要全量编译/预处理，直接违背「无需完整编译即可扫描」的核心能力，且是
独立工具链、不可嵌入——引入等于把 secguard 变成 CBMC 的壳，价值为零。

**结论**：证据驱动可验证判定机制在 **P0 + P1 收敛**，不引入形式化求解器 / 成熟验证工具。

**不改变生产告警门禁**：现有 `findings.validation_status` / `strict` 导出门禁保持不变，验证内核
继续以 Shadow Mode 旁路运行，直到 P1 剩余 + Phase 4 完整对照证明其相对现有架构更可靠
（issue §13 禁止事项 13）。
