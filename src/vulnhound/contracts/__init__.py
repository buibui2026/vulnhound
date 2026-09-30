"""vulnhound 契约层：状态机纯函数、统一异常与跨模块数据类型（零依赖，供所有模块消费）。"""

from vulnhound.contracts.authz import (
    ApprovalDecision,
    ApprovalRequest,
    AuthorizationRecord,
    DenyReason,
    GuardDecision,
    OutboundRequest,
    Scope,
)
from vulnhound.contracts.engine import (
    BaselineResponse,
    CandidateFinding,
    Entry,
    EntryId,
    Param,
    SessionInfo,
    SiteMap,
    Verdict,
)
from vulnhound.contracts.errors import (
    AuthorizationDenied,
    IllegalTransition,
    LLMUnavailable,
    OutboundError,
    PluginError,
    ScanNotFound,
    TargetUnreachable,
    VulnhoundError,
)
from vulnhound.contracts.llm import LLMMessage, LLMResponse, ToolCall, Usage
from vulnhound.contracts.results import Evidence, Finding, Severity
from vulnhound.contracts.rows import AgentTraceRow, HttpTraceRow, ScanEventRow, ScanRow
from vulnhound.contracts.service_io import (
    ApprovalView,
    FindingChain,
    ScanRef,
    ScanSnapshot,
    StartScanRequest,
    TraceView,
)
from vulnhound.contracts.state import ScanEvent, ScanPhase, ScanState, next_phase, next_state
from vulnhound.contracts.tools import Permission, ToolCtx, ToolError, ToolResult
from vulnhound.contracts.vulndb import CheckDef

__all__ = [
    "AgentTraceRow",
    "ApprovalDecision",
    "ApprovalRequest",
    "ApprovalView",
    "AuthorizationDenied",
    "AuthorizationRecord",
    "BaselineResponse",
    "CandidateFinding",
    "CheckDef",
    "DenyReason",
    "Entry",
    "EntryId",
    "Evidence",
    "Finding",
    "FindingChain",
    "GuardDecision",
    "HttpTraceRow",
    "IllegalTransition",
    "LLMMessage",
    "LLMResponse",
    "LLMUnavailable",
    "OutboundError",
    "OutboundRequest",
    "Param",
    "Permission",
    "PluginError",
    "ScanEvent",
    "ScanEventRow",
    "ScanNotFound",
    "ScanPhase",
    "ScanRef",
    "ScanRow",
    "ScanSnapshot",
    "ScanState",
    "Scope",
    "SessionInfo",
    "Severity",
    "SiteMap",
    "StartScanRequest",
    "TargetUnreachable",
    "ToolCall",
    "ToolCtx",
    "ToolError",
    "ToolResult",
    "TraceView",
    "Usage",
    "Verdict",
    "VulnhoundError",
    "next_phase",
    "next_state",
]
