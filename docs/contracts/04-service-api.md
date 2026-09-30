# Service 层契约（FastAPI API 唯一入口）

> 同一组 pydantic 请求/响应模型（`src/vulnhound/contracts/service_io.py`），api 路由与测试共同消费。无 CLI；工程师、CI、未来 Web 面板全部走这组 API。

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
    """单漏洞完整取证链：GET /findings/{fid}/trace 的输出。"""
    finding: Finding
    evidence: list[Evidence]
    http_traces: list[HttpTraceRow]
    triage: str | None                      # TriageOutput.reason

class ApprovalView(BaseModel):
    request: ApprovalRequest                # GET /scans/{id}/approval 展示
    # 决策通过 POST /scans/{id}/approve（body: ApprovalDecision）提交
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

## §3 错误 → HTTP 映射

| 领域异常 | HTTP 状态码 |
|---|---|
| `AuthorizationDenied` | 403 |
| `ScanNotFound` | 404 |
| `IllegalTransition` | 409 |
| `TargetUnreachable` | 502 |
| `PluginError` | 422 |
| `LLMUnavailable`（已降级则不抛） | — |
| 未捕获 | 500（带 trace id） |

## §4 长任务与审批约定

- `start_scan` / `retest` 立即返回 `ScanRef`（HTTP 202），进度轮询 `GET /scans/{id}`；SSE 推送二期。
- **human-in-loop 审批回路（纯 API）**：`GET /scans/{id}/approval` 取审批单 → 人确认 → `POST /scans/{id}/approve` 提交 ApprovalDecision → 授权落库 → scan 继续。CI 模式（`ci: true`）不走此回路，未预授权直接 rejected。
- CI 预授权：`POST /authorizations` 提前写入授权清单。

## §5 OpenAPI 与文档同步

FastAPI 自动生成的 OpenAPI schema 即 API 契约的机器可读版；CI 校验 OpenAPI 快照防漂移（M5 门禁）。
