# 契约变更记录（全局可见——任何分支改契约必须先在本文件登记并独立 PR 先行合入）

格式：`- YYYY-MM-DD | 分支/线 | 变更 | 受影响消费方`
---

- 2026-10-01 | M0 汇合 | 新增 OutboundRequest.scan_id；Store.update_http_trace；save_evidence(finding_id, ev)；
  save/get_approval_request + fail_scan；list_authorizations；GateKeeper.check(ci=) | auth/store/orchestrator/api
- 2026-10-01 | B线 | 新增 contracts/agent_io.py、contracts/skills.py（SkillMeta/SkillContent） | agents/skills
- 2026-10-01 | A线 | OutboundRequest.body/content_type；Param.value；CandidateFinding.trigger_request/matched_param | auth(消费)/engine
- 2026-10-01 | M3 | BaselineResponse.trace_id；CandidateFinding.trace_ids | engine/store(evidence 直连)
- 2026-10-01 | D线 | retesting 迁移矩阵补 phase_done/fail 两行 | orchestrator
- 2026-10-01 | M4 | Store 契约扩展 skills/mcps 注册表持久化方法 | service/plugins
- 2026-10-01 | 解耦重构 | 无契约变更（行为等价重构） | —
- 2026-10-01 | M6 B线 | Store 协议扩展 agent_events（append_agent_event / get_agent_events，schema v3 新表）+ rows.py 新增 AgentEventRow/AgentEventType | store/agents(session 事件发射)/api(agent-events 端点)
（以上为追溯补记；此后变更逐条先行登记）
