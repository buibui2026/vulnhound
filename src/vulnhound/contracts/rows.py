"""存储行契约：store 落库的行类型即跨模块契约（docs/contracts/01 §6）。"""

from datetime import datetime

from pydantic import BaseModel

from vulnhound.contracts.state import ScanPhase, ScanState


class ScanRow(BaseModel):
    """scan 表行：状态机唯一权威落点。"""

    id: str
    target_id: str
    state: ScanState  # 见 02 §7
    phase: ScanPhase | None
    created_at: datetime
    updated_at: datetime
    error_ctx: str | None = None  # failed 时保留上下文
    requested_checks: list[str] = []  # 创建时请求的检测项（报告附录透明性用）


class ScanEventRow(BaseModel):
    """scan_events 表行：每次状态迁移的审计记录。"""

    scan_id: str
    from_state: ScanState
    to_state: ScanState
    phase: ScanPhase | None
    trigger: str
    reason: str | None
    ts: datetime


class HttpTraceRow(BaseModel):
    """http_trace 表行：完整取证链的锚点。"""

    id: str
    scan_id: str
    method: str
    url: str
    status: int | None
    latency_ms: float | None
    initiator: str
    finding_id: str | None
    ts: datetime
    # 请求/响应摘要落 evidence 语义由 store 内部处理


class AgentTraceRow(BaseModel):
    """agent_traces 表行：agent 执行摘要（digest 压缩原文）。"""

    id: str
    scan_id: str
    role: str
    messages_digest: str
    tool_calls: list[str]
    tokens_in: int
    tokens_out: int
    output_digest: str
    ts: datetime
