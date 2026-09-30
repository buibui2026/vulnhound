# Service 层契约（CLI 与 FastAPI 共用）

> 同一组 pydantic 请求/响应模型（`src/vulnhound/contracts/service_io.py`），CLI 进程内调用与 FastAPI 路由消费同一 service 方法。**M5 验收项：同一用例经 CLI 与 API 执行，结果语义一致。**

## §1 请求/响应模型

```python
class StartScanRequest(BaseModel):
    targets: list[str]                      # 多目标
    checks: list[str] | None = None         # 限定检测项；None=授权清单全量
    ci: bool = False                        # CI 模式：未授权直接拒
    max_concurrency: int = 3

class ScanRef(BaseModel):
    scan_id: str
    state: ScanState

class ScanSnapshot(BaseModel):
    scan_id: str; target: str
    state: ScanState; phase: ScanPhase | None
    findings_summary: dict[str, int]        # status → count
    progress: dict[str, int]                # entries_tested / requests_sent / …

class TraceView(BaseModel):
    scan_id: str
    events: list[ScanEventRow]
    http_traces: list[HttpTraceRow]
    agent_traces: list[AgentTraceRow]

class FindingChain(BaseModel):
    """单漏洞完整取证链：vh trace --finding <fid> 的输出。"""
    finding: Finding
    evidence: list[Evidence]
    http_traces: list[HttpTraceRow]
    triage: str | None                      # TriageOutput.reason

class ApprovalView(BaseModel):
    request: ApprovalRequest                # 展示给工程师
    # 决策通过 approve(scan_id, ApprovalDecision) 提交
```

## §2 用例签名（service 对外接口）

```python
class ScanService:
    async def start_scan(req: StartScanRequest) -> ScanRef
    async def approve(scan_id: str, decision: ApprovalDecision) -> ScanRef
    async def pause(scan_id: str) -> ScanSnapshot
    async def resume(scan_id: str) -> ScanSnapshot
    async def cancel(scan_id: str) -> ScanSnapshot
    async def retry(scan_id: str) -> ScanSnapshot
    async def retest(scan_id: str) -> ScanRef
    async def get_scan(scan_id: str) -> ScanSnapshot
    async def get_trace(scan_id: str, finding_id: str | None = None) -> TraceView | FindingChain

class AuthService:      # list/renew/revoke + 审批单生成
class PluginService:   # skill / mcp 安装、信任确认
class ReportService:   # gen(scan_id, format) → 文件路径
```

## §3 错误 → 退出码 / HTTP 映射（两入口同语义）

| 领域异常 | CLI 退出码 | HTTP 状态码 |
|---|---|---|
| `AuthorizationDenied` | 2 | 403 |
| `ScanNotFound` | 3 | 404 |
| `IllegalTransition` | 4 | 409 |
| `TargetUnreachable` | 5 | 502 |
| `PluginError` | 6 | 422 |
| `LLMUnavailable`（已降级则不抛） | — | — |
| 未捕获 | 1 | 500（带 trace id） |

## §4 长任务约定

- `start_scan` / `retest` 立即返回 `ScanRef`（HTTP 202 / CLI 异步任务句柄），进度轮询 `get_scan`。
- 状态变更主动推送（SSE/WebSocket）二期；本期轮询即契约。

## §5 OpenAPI 与文档同步

FastAPI 自动生成的 OpenAPI schema 即 API 契约的机器可读版；`docs/contracts/04-service-api.md` 与之同步变更（CI 校验 OpenAPI 快照，防漂移）。
