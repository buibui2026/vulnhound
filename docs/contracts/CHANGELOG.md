# contracts CHANGELOG

契约变更登记（配套 tests/contracts/test_fingerprint.py 的 EXPECTED 同步更新）。

## 2026-10-02 — reasoning_content 回传（思维链模型支持）

- `contracts/llm.py`：`LLMMessage` / `LLMResponse` 新增 `reasoning: str | None`。
- 动机：deepseek-v4-flash 等思维链模型要求 assistant 历史
  消息携带 `reasoning_content` 回传，否则 422
  （`The reasoning_content in the thinking mode must be passed back to the API`）。
- 贯通：`agents/llm.py` `_parse` 提取 / `_wire` 回传；
  `agents/session.py` 把 `resp.reasoning` 转存进 assistant LLMMessage。
- 兼容性：字段可空，非思维链模型（deepseek-chat / gpt 系列）不受影响。

## 2026-10-02（二）— Attack 重构 + 定向复测

- `agent_io.py`：`AttackTask`/`AttackOutput` 重构为 finding 中心形态
  （旧形态 entry/baseline/check + payloads 建议弃用）——Attack Agent 现经
  `submit_exploit` 工具直接提交深挖结论（exploited/severity/证明对）。
- `service_io.py`：新增 `RetestRequest`（finding_ids/entry_ids/check_ids
  三类过滤，POST /scans/{id}/retest 可选体）。

## 2026-10-02（三）— ScanSnapshot.created_at + 扫描删除

- `service_io.py`：`ScanSnapshot` 新增 `created_at`（列表页时间列）。
- 配套：`DELETE /scans/{id}`（仅终态，级联 findings/evidence/trace/events）。

## 2026-10-02（四）— ScanSnapshot.updated_at

- `service_io.py`：`ScanSnapshot` 新增 `updated_at`（报告中心算运行时长）。

## 2026-10-02（五）— agent_gate（引擎/Agent 分段扫描）

- `rows.py`：`ScanRow.agent_gate`；`service_io.py`：`StartScanRequest.agent_gate`；
  `protocols.py`：`create_scan` 增可选参。
- 语义：True 时引擎段（recon→verify）完成后自动 PAUSE（断点=triage），
  人工经 `POST /scans/{id}/resume` 发起 Agent 段（attack 深挖 + triage + report）。
- attack 注入从 VERIFY 移至 TRIAGE 开头（引擎段保持纯确定性）。

## 2026-10-02（六）— HttpTraceRow.body（payload 可见性）

- `rows.py`：`HttpTraceRow` 新增 `body`；门卫 send 落 trace 时携带请求体。
- 动机：同一 URL × 不同 payload 的检测请求在 trace 里不可区分（审计/面板显示需要）。
