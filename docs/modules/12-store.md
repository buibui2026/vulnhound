# store — 存储层（SQLite）

> 唯一的持久化出口。业务模块不写 SQL，只消费 Store 接口——未来换 PG 只动这里。

## 职责边界

- **做**：SQLite 连接管理（WAL，单写者）、领域对象读写、trace 四表写入、迁移（schema version）。
- **不做**：业务语义（谁在什么时机写什么——上层决定）。

## 数据模型（核心表）

| 表 | 内容 | 关键字段 |
|---|---|---|
| `targets` | 登记的目标 | url, created_at |
| `authorizations` | 授权清单（D1） | target_pattern, scope(json), allowed_check_ids(json), expires_at, approved_by |
| `scans` | 扫描任务 | target_id, state, phase, created_at, updated_at, error_ctx |
| `scan_events` | 状态机轨迹 | scan_id, from_state, to_state, phase, trigger, reason, ts |
| `http_trace` | 每个出站请求/响应 | scan_id, method, url, status, latency_ms, initiator(detector/tool/mcp), finding_id, ts |
| `agent_traces` | 每次 LLM 调用 | scan_id, role, messages_digest, tool_calls(json), tokens_in/out, output_digest, ts |
| `findings` | 候选/已验证/判定后 | scan_id, check_id, entry_ref, evidence_id, verdict(candidate/verified/confirmed/FP/needs_review), triage_reason |
| `evidence` | 证据链 | finding_id, request_snippet, response_snippet, poc_steps |

**不变量 D 的落点**：AuthGuard 放行前先写 `http_trace`（先落库再发包，零遗漏）。

## 模块 DFD

```mermaid
flowchart LR
    auth(["auth"]) -->|"授权清单/trace 前置写入"| store[("SQLite (WAL)<br/>8 张领域表")]
    orch(["orchestrator"]) -->|"scans/scan_events"| store
    engine(["engine"]) -->|"findings/evidence"| store
    agents(["agents"]) -->|"agent_traces"| store
    svc(["service · cli · api"]) -->|"查询视图"| store
    store -->|"领域对象"| auth & orch & engine & agents & svc
```


> 本模块涉及的完整契约定义见 docs/contracts/02-seam-protocols.md §5（Store 协议）+ 01（存储行类型）。

## 数据契约

- `Store` 接口（async）：各表 CRUD + 三个查询视图（ScanSnapshot / TraceTimeline / FindingChain）。
- 领域对象为 dataclass/pydantic，与 service 层模型对齐。

## 依赖

- 依赖：无（最底层）。
- 被依赖：所有模块（读或写）。

## 错误处理

写冲突靠 WAL + 单写者队列；状态迁移与事件落库同事务（原子，不留孤儿状态）；损坏库启动时检测并拒绝运行（fail-fast）+ 提示恢复路径；迁移向前兼容。

## 测试要点

- 事务原子性（迁移+事件同生共死）；查询视图正确性；WAL 并发读写冒烟；迁移脚本升级测试。测试用内存/临时库，`Store` 接口 mock 供上层单测。

## 关联里程碑

M0（建库+首批表）、M1（trace/findings 视图）、M2（agent_traces）、M5（retest 关联查询）。
