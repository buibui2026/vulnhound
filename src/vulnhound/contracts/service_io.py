"""Service 层请求/响应模型：api 路由与测试共同消费（docs/contracts/04 §1）。"""

from pydantic import BaseModel

from vulnhound.contracts.authz import ApprovalRequest
from vulnhound.contracts.results import Evidence, Finding
from vulnhound.contracts.rows import AgentTraceRow, HttpTraceRow, ScanEventRow
from vulnhound.contracts.state import ScanPhase, ScanState


class StartScanRequest(BaseModel):
    """创建扫描：checks=None 表示授权清单全量；ci 模式未预授权直接拒。"""

    targets: list[str]  # 多目标
    checks: list[str] | None = None  # 限定检测项；None=授权清单全量
    ci: bool = False  # CI 模式：未授权直接拒
    max_concurrency: int = 3
    agent_gate: bool = False  # True=引擎扫描完自动暂停，人工点按钮再跑 Agent 阶段


class RetestRequest(BaseModel):
    """定向复测：三类 id 至少给一类；都空 = 全量复测（重跑全部入口）。

    finding_ids 优先——由 finding 反查 entry/check，语义是"对这些发现做二次确认"。
    """

    finding_ids: list[str] = []
    entry_ids: list[str] = []
    check_ids: list[str] = []


class ScanRef(BaseModel):
    """start_scan/retest 的立即返回（HTTP 202）。"""
    scan_id: str
    state: ScanState


class ScanSnapshot(BaseModel):
    """进度轮询（GET /scans/{id}）的响应体。"""

    scan_id: str
    target: str
    state: ScanState
    phase: ScanPhase | None
    findings_summary: dict[str, int]  # status → count
    progress: dict[str, int]  # entries_tested / requests_sent / …
    created_at: str | None = None  # ISO 时间（列表页时间列；历史行可缺省）
    updated_at: str | None = None  # 最后状态迁移时间（终态即结束时间；算运行时长用）


class TraceView(BaseModel):
    """GET /scans/{id}/trace 的输出：三类 trace 并列。"""

    scan_id: str
    events: list[ScanEventRow]
    http_traces: list[HttpTraceRow]
    agent_traces: list[AgentTraceRow]


class FindingChain(BaseModel):
    """单漏洞完整取证链：GET /findings/{fid}/trace 的输出。"""

    finding: Finding
    evidence: list[Evidence]
    http_traces: list[HttpTraceRow]
    triage: str | None  # TriageOutput.reason


class ApprovalView(BaseModel):
    """GET /scans/{id}/approval 展示；决策经 POST /scans/{id}/approve 提交。"""

    request: ApprovalRequest


# —— M4 插件面 ——


class MountMcpRequest(BaseModel):
    """POST /mcps：挂载 stdio MCP server。trusted=显式信任确认（缺省拒）。"""

    name: str
    command: list[str]
    trusted: bool = False


class McpView(BaseModel):
    """GET /mcps 的条目：注册 + 实时状态。"""

    name: str
    command: list[str]
    status: str  # available / failed / unavailable
    tool_names: list[str]
    trusted: bool
