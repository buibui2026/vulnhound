"""存储行契约：store 落库的行类型即跨模块契约（docs/contracts/01 §6）。"""

from datetime import datetime
from typing import Literal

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
    agent_gate: bool = False  # True=引擎扫完(VERIFY)自动暂停，等人工发起 LLM 测试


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
    body: str | None = None  # 请求体（POST payload 等；GET 的 payload 在 URL 里）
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


AgentEventType = Literal["task_start", "llm_call", "tool_call", "output", "done"]
"""agent 执行流事件五类（spec §6）；payload 形状按 event_type 分形：
task_start={task_json} / llm_call={turn, tokens_in, tokens_out, decision, message_digest} /
tool_call={tool_name, permission, args_json, result_json, trace_id} /
output={output_json, schema_valid} / done={total_turns, total_tokens, total_tools}。"""


class AgentEventRow(BaseModel):
    """agent_events 表行（M6）：结构化执行流事件——agent_traces 只存哈希摘要，
    本表存可下钻的决策/参数/结果明细。seq 在同一 scan+role 内递增。"""

    id: str
    scan_id: str
    role: str  # recon / triage / report / attack
    seq: int
    event_type: AgentEventType
    ts: datetime
    payload: dict


class PluginRegistration(BaseModel):
    """plugin_registrations 表行（M4）：skills/mcps 注册持久化。

    kind=skill 时 spec 为 {"source": 路径或 URL}；kind=mcp 时为
    {"command": [启动命令]}。trusted 仅对 mcp 有意义（挂载信任确认）。
    """

    kind: Literal["skill", "mcp"]
    name: str
    spec: dict
    trusted: bool = False
    created_at: datetime | None = None  # store 落库时补齐；查询视图必填
