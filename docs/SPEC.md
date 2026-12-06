# 技术规格与契约规范 (`bridge_inspect_rag`)

## 1. 系统拓扑与模块依赖有向无环图

本项目采用 7 个物理隔离的领域子包，顶层仅通过 `pipeline.py`、`cli.py`、`server.py` 串联，模块间仅允许经 `contracts.py`、`service.py` 或 `__init__.py` 公开门面引用：

- `M1 cable_stay_resolver` -> `{core}`
- `M2 bridge_section_acl` -> `{core}`
- `M3 manual_epoch_pruner` -> `{core}`
- `M4 span_hybrid_retriever` -> `{core, M1.contracts, M2.contracts, M3.contracts}`
- `M5 defect_cite_verifier` -> `{core, M1.contracts, M4.contracts}`
- `M7 inspect_rag_receipt` -> `{core, M1..M5.contracts}`
- `M6 bridge_doc_ledger` -> `{core, M2.service, M3.service, M4.service, M7.service}`

## 2. 核心数据结构契约

### 2.1 字符偏移映射 (`TokenOffsetSpan` / `MeasuredMetric`)

- 对原始输入串 `raw_text` 逐簇构建 `norm_to_raw[k] = (raw_start, raw_end)`。
- 任意规范化后匹配区间 `[ns, ne)` 满足不变量：`raw_text[start:end] == raw_slice`，且单位统一归算为标准工程量纲：
  - 力：`MN -> 1000 * kN`
  - 应力：`GPa -> 1000 * MPa`
  - 长度：`cm -> 10 * mm`，`m -> 1000 * mm`

### 2.2 桥区标段 ACL 裁决 (`AclEvaluationDecision`)

- 规则元组 `(rule_id, role, section_code, contract_lot, effect, priority_tier, valid_from, valid_to)`。
- 仲裁排序键：`(-priority_tier, -(1 if effect == "DENY" else 0), -specificity, rule_id)`。
- 在 `deny_overrides_allow = true` 下，只要匹配的最高 `DENY` 层级 `>=` 最高 `ALLOW` 层级即判 `DENY`；未命中任何规则默认 `DENY` (`ACL_NO_MATCH_DEFAULT_DENY`)。

### 2.3 半开区间时效剪枝 (`EpochPruneReport`)

- 所有时间戳先解析为 UTC POSIX 秒 `t = parse_utc_timestamp(as_of_iso)`。
- 有效条文判定：`status not in {ABOLISHED, REVOKED, SUPERSEDED, RETIRED}` 且 `effective_from <= t < effective_to`（`effective_to is None` 表示长期有效）。
- 同族 `family_id` 若存在两个非废止条文满足 `max(s1, s2) < min(e1, e2)`，触发 `EPOCH_OVERLAP_CONFLICT` 并按 `(-manual_version, -effective_from_utc, clause_id)` 确定性择优。

### 2.4 混合检索评分、温度校准与 OOD 拒识 (`RetrievalCalibrationReport`)

- 稀疏路 BM25：$\text{IDF}(t) = \ln\left(1 + \frac{N - df_t + 0.5}{df_t + 0.5}\right)$，采用 Welford 单趟方差计算 $z_{\text{bm25}}$（标准差下限 $10^{-6}$）。
- 密集路向量：基于 `blake2b` 确定性 64 维符号特征哈希并做 $L_2$ 单位化，计算余弦相似度及 $z_{\text{dense}}$。
- RRF 与 IPS 融合分：
  $$S_i = \left(w_b z_{\text{bm25}, i} + w_d z_{\text{dense}, i} + w_r \cdot k_{\text{rrf}} \left(\frac{1}{k_{\text{rrf}} + r_{b,i}} + \frac{1}{k_{\text{rrf}} + r_{d,i}}\right)\right) \cdot \left(\frac{1}{\max(p_i, 0.25)}\right)^{\gamma}$$
- 稳定化 LogSumExp 与温度缩放 Softmax（含显式 `null_logit = 2.15`）：
  $$\text{LSE}(x) = m + \ln \sum_j \exp(x_j - m), \quad m = \max_j x_j$$
  $$E(x) = -T \cdot \text{LSE}(r / T)$$
- 当 $E(x) > \tau_{\text{energy}}$ 或 $\max \text{sim} < \tau_{\text{sim}}$ 或 $\max \text{overlap} < \tau_{\text{overlap}}$ 时触发 `OOD_REJECTED`。

### 2.5 乐观锁账本与缓存失效 (`LedgerMutationReceipt`)

- `epoch_state` 表维护 `manual_epoch` 与 `acl_epoch` 的单调版本号。
- SQLite `BEGIN IMMEDIATE` 事务内校验 `current_version == expected_version`，不一致抛出 `StaleVersionError`（HTTP 409 `STALE_VERSION_CONFLICT`）。
- 提交成功后更新 `epoch_hash`，同步清理 `bridge_section_acl`、`manual_epoch_pruner` 与 `span_hybrid_retriever` 内存缓存。

## 3. 退化与错误原因码

| 原因码 | 语义 | 处置结果 |
|---|---|---|
| `OK` | 权限、时效、OOD 与跨度核验全部通过 | `ISSUED` |
| `ACL_DENIED` | 命中显式拒绝规则或请求标段不在授权范围 | `REJECTED` |
| `ACL_NO_MATCH_DEFAULT_DENY` | 未命中任何授权规则，默认拒绝 | `REJECTED` |
| `CLAUSE_ABOLISHED` | 条文已废止、撤销或超出 `[effective_from, effective_to)` | 检索前剪枝 |
| `CLAUSE_NOT_YET_EFFECTIVE` | 当前时间早于 `effective_from` | 检索前剪枝 |
| `EPOCH_OVERLAP_CONFLICT` | 同族条文生效区间存在重叠 | 标记冲突并按新版择优 |
| `OOD_REJECTED` | 分布外查询或低相关性触发能量拒识 | `REJECTED` |
| `CITATION_UNGROUNDED` | 引文切片无法回溯原文或偏移错位 | `REJECTED` |
| `STALE_VERSION_CONFLICT` | 账本提交携带过期版本号 | 回滚并拒绝 |
| `RECEIPT_DIGEST_TAMPERED` | 回执整单 SHA-256 摘要重算不一致（含分节定位） | 对账阻断交班 |
| `DISPOSITION_TAMPERED` | 处置等级/ verdict / work_order 分节摘要失配 | 对账阻断交班 |
| `CITATION_TAMPERED` | 引文列表分节摘要失配（引文被改动） | 对账阻断交班 |
| `CITATION_SPAN_DRIFT` | 引文偏移在现行语料中无法回溯到原文窗口 | 对账阻断交班 |
| `CITATION_TARGET_DRIFT` | 引文的桥区/标段/版本与现行条文不一致 | 对账阻断交班 |
| `CITATION_CLAUSE_MISSING` | 引文指向的条文已不在现行语料，缺依据不得判已核实 | 对账阻断交班 |
| `ABOLISHED_CITATION_LEAK` | 引文命中回执自身记录的已剪枝（废止/未生效）条文 | 对账阻断交班 |
| `BATCH_CITATION_SUSPICION` | 同批（trace_id）异常处置采用的引文被本处置共用，需继续核对 | 对账阻断交班 |
| `CITATION_EXCERPT_REDACTED` | 回查人当前标段权限已收回，引文原文被脱敏（仅留偏移/标识） | 回查脱敏，不判异常 |
| `RECEIPT_NOT_FOUND` | 回查的回执或 attempt 不存在 | HTTP 422 |

## 4. 交班对账与引文核验契约

### 4.1 追加式回执与防篡改摘要

- 回执以 `(receipt_id, attempt_no)` 复合主键追加写入 `audit_receipt_attempts`，同一次巡检（同 `trace_id`）重试只追加新 attempt，绝不覆盖、不删除原回执；`attempt_no` 由库内 `MAX(attempt_no)+1` 单调分配。
- 旧版单行表 `audit_receipts` 在初始化时一次性迁移为 attempt 1，迁移幂等（`INSERT OR IGNORE` + 迁移后清空旧表）。
- 整单摘要 `receipt_digest` 对除 `receipt_digest`、`_body_digest` 外的全部规范字段重算 SHA-256；对账严格比对，不再以“结构完整”作为兜底通过。
- 另存 `section_digests`（acl/epoch/retrieval/disposition/citations 五个分节摘要），摘要失配时定位到具体被改动的分节：处置等级变动 → `DISPOSITION_TAMPERED`，引文变动 → `CITATION_TAMPERED`。

### 4.2 引文回查核验（检索引文核验结论）

- 对账对每条 `grounded_citation` 输出 `CitationVerification`：`GROUNDED/UNGROUNDED`、原因码、字符偏移与条文标识；结论对象不含任何条文原文。
- 回查依据现行语料重验：偏移须落在条文原文内且落在引文窗口内（`CITATION_SPAN_DRIFT`），桥区/标段/版本须一致（`CITATION_TARGET_DRIFT`），条文须仍存在（`CITATION_CLAUSE_MISSING`），且不得命中本回执 `pruned_clause_ids`（`ABOLISHED_CITATION_LEAK`）。

### 4.3 标段权限收回后的回查脱敏

- 回查入口 `GET /api/v1/bridge/receipts/review` 用回查人**当前**身份与现行 ACL 重新裁决（非复用回执固化的旧授权）。
- 对当前授权不再覆盖的桥区/标段，引文 `clause_excerpt` 替换为 `[REDACTED:SECTION_PERMISSION_REVOKED]` 并标记 `CITATION_EXCERPT_REDACTED`，保留 `clause_id`、版本、`[start,end)` 偏移用于审计；最近回执列表统一剥离引文原文。

### 4.4 同批引文传播与交班裁定

- 以 `trace_id` 为巡检批次，构建 `clause_id -> 采用该引文的回执 attempt 集合` 索引。
- 当某条异常回执（存在阻断类发现）的引文被同批其他处置采用时，对这些处置追加 `BATCH_CITATION_SUSPICION` 并要求继续核对；缺依据（`CITATION_CLAUSE_MISSING` 等）的处置一律不得记为已核实。
- 系统对每个回执 attempt 与整批分别裁定 `HANDOVER_READY` / `HANDOVER_BLOCKED`：任一回执命中 `BLOCKING_FINDINGS`，整批 `handover_status = HANDOVER_BLOCKED`。
