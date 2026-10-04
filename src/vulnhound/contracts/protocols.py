"""六接缝协议：typing.Protocol 结构化类型（docs/contracts/02 §1–§6）。

结构化类型——实现方不需要继承任何基类，长成这样就算实现；
每个接缝配一份共享契约测试（tests/contracts/bases.py，实现方继承即得全套用例）。
§7 状态机接缝是纯函数而非 Protocol，已在 state.py 实现。
"""

from collections.abc import Awaitable, Callable
from typing import Protocol, runtime_checkable

from pydantic import BaseModel

from vulnhound.contracts.authz import (
    ApprovalDecision,
    ApprovalRequest,
    AuthorizationRecord,
    GuardDecision,
    OutboundRequest,
)
from vulnhound.contracts.engine import (
    BaselineResponse,
    CandidateFinding,
    Entry,
    SessionInfo,
    Verdict,
)
from vulnhound.contracts.llm import LLMMessage, LLMResponse
from vulnhound.contracts.results import Evidence, Finding
from vulnhound.contracts.rows import (
    AgentEventRow,
    AgentEventType,
    AgentTraceRow,
    HttpTraceRow,
    PluginRegistration,
    ScanRow,
)
from vulnhound.contracts.service_io import FindingChain, TraceView
from vulnhound.contracts.state import ScanEvent, ScanPhase, ScanState
from vulnhound.contracts.tools import Permission, ToolCtx, ToolResult
from vulnhound.contracts.vulndb import CheckDef

GateSender = Callable[[OutboundRequest], Awaitable[BaselineResponse]]
"""唯一出站函数类型（包装 GateKeeper，自动限速 + trace）。"""


class EngineCtx(BaseModel):
    """检测器运行上下文：检测器只能通过它出站，不能自建 HTTP 客户端。"""

    scan_id: str
    check: CheckDef  # 本检测器绑定的漏洞定义
    session: SessionInfo | None = None  # 登录会话
    send: GateSender  # 唯一出站函数（包装 GateKeeper，自动限速+trace）


@runtime_checkable
class Detector(Protocol):
    """一个 vulndb check 的检测逻辑。实现规则：
    - 只经 ctx.send 出站；无 I/O 全局状态；
    - 纯函数语义：同输入同输出（可重复、可测试）；
    - 异常 = 检测器自身缺陷，由编排层熔断，不产生 finding。"""

    check_id: str

    async def detect(
        self, entry: Entry, baseline: BaselineResponse, ctx: EngineCtx
    ) -> list[CandidateFinding]: ...


@runtime_checkable
class Verifier(Protocol):
    """低影响 POC 复核。约束：无害 canary、最小延时、能清理则清理；
    时间型判定必须重放 ≥2 次多数决（抗抖动写进契约测试）。"""

    async def verify(self, candidate: CandidateFinding, ctx: EngineCtx) -> Verdict: ...


@runtime_checkable
class Tool(Protocol):
    """agent 工具（mcp 工具同协议并入）。执行规则由 tools 模块保证，写进契约测试。"""

    name: str
    description: str  # 进入 LLM 的工具说明
    parameters: dict  # JSON Schema（LLM tool calling 用）
    permission: Permission  # safe / network / destructive

    async def run(self, args: dict, ctx: ToolCtx) -> ToolResult: ...


@runtime_checkable
class LLMClient(Protocol):
    """唯一 LLM 出口。实现方：openai 兼容 HTTP；测试方：mock 回归。"""

    async def complete(
        self,
        messages: list[LLMMessage],
        *,
        tools: list[dict] | None = None,  # OpenAI tools schema
        model: str | None = None,  # 覆盖全局配置
        max_tokens: int | None = None,
    ) -> LLMResponse: ...


@runtime_checkable
class Store(Protocol):
    """存储接缝：所有模块 ↔ store。实现可换（SQLite→PG）只要契约测试绿。"""

    # —— 扫描 ——
    async def create_scan(self, target_id: str, requested_checks: list[str],
                          *, agent_gate: bool = False) -> ScanRow: ...

    async def transition_scan(
        self,
        scan_id: str,
        event: ScanEvent,
        *,
        trigger: str,
        reason: str | None = None,
        phase: ScanPhase | None = None,  # phase_done 时推进（断点恢复粒度）
    ) -> ScanRow: ...

    async def get_scan(self, scan_id: str) -> ScanRow: ...
    async def save_approval_request(self, scan_id: str, req: ApprovalRequest) -> None: ...
    async def get_approval_request(self, scan_id: str) -> ApprovalRequest: ...  # 无则 ScanNotFound
    async def fail_scan(self, scan_id: str, error_ctx: str) -> ScanRow: ...  # FAIL 迁移+上下文

    async def list_scans(self, states: list[ScanState] | None = None) -> list[ScanRow]: ...

    # —— 授权（D1）——
    async def save_authorization(self, rec: AuthorizationRecord) -> None: ...

    async def match_authorizations(self, url: str) -> list[AuthorizationRecord]: ...
    async def list_authorizations(self) -> list[AuthorizationRecord]: ...

    async def revoke_authorization(self, target_pattern: str) -> None: ...

    # —— 插件注册（M4：skills/mcps 持久化）——
    async def save_plugin_registration(self, reg: PluginRegistration) -> None: ...
    # 同名（kind+name）重存 = 覆盖

    async def list_plugin_registrations(
        self, kind: str
    ) -> list[PluginRegistration]: ...

    async def remove_plugin_registration(self, kind: str, name: str) -> None: ...

    # —— trace（D2，不变量 D 的落点）——
    async def append_http_trace(self, row: HttpTraceRow) -> str: ...  # 返回 trace_id

    async def update_http_trace(
        self, trace_id: str, *, status: int | None, latency_ms: float | None
    ) -> None: ...  # 发包后回填结果（trace 行先于包存在）

    async def append_agent_trace(self, row: AgentTraceRow) -> None: ...

    # —— agent 执行流事件（M6 §6：结构化明细，schema v3）——
    async def append_agent_event(
        self, scan_id: str, role: str, seq: int,
        event_type: AgentEventType, payload: dict,
    ) -> None: ...
    # seq 由写入方保证同一 scan+role 内递增

    async def get_agent_events(
        self, scan_id: str, role: str | None = None
    ) -> list[AgentEventRow]: ...
    # 按 role 过滤；组内 seq 升序（无 role 时按 role 分组 + 组内 seq）

    # —— finding / 证据 ——
    async def save_evidence(self, finding_id: str, ev: Evidence) -> str: ...

    async def upsert_finding(self, f: Finding) -> None: ...

    async def get_findings(
        self, scan_id: str, statuses: list[str] | None = None
    ) -> list[Finding]: ...

    # —— 查询视图 ——
    async def get_trace_timeline(
        self, scan_id: str, finding_id: str | None = None
    ) -> TraceView: ...

    async def get_finding_chain(self, finding_id: str) -> FindingChain: ...


@runtime_checkable
class GateKeeper(Protocol):
    """全系统唯一出站口。实现 = auth.AuthGuard。"""

    async def check(self, req: OutboundRequest, *, ci: bool | None = None) -> GuardDecision: ...
    # ci 覆盖请求级 CI 模式（None=用构造默认）

    async def send(
        self,
        req: OutboundRequest,
        *,
        session: SessionInfo | None = None,
        timeout: float = 30.0,
    ) -> BaselineResponse: ...

    async def request_approval(self, req: ApprovalRequest) -> ApprovalRequest: ...

    async def record_approval(
        self, decision: ApprovalDecision, req: ApprovalRequest
    ) -> AuthorizationRecord: ...
