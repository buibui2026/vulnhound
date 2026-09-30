"""vulnhound 契约层：状态机纯函数、统一异常与跨模块数据类型（零依赖，供所有模块消费）。"""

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
from vulnhound.contracts.results import Evidence, Finding, Severity
from vulnhound.contracts.state import ScanEvent, ScanPhase, ScanState, next_phase, next_state
from vulnhound.contracts.vulndb import CheckDef

__all__ = [
    "AuthorizationDenied",
    "BaselineResponse",
    "CandidateFinding",
    "CheckDef",
    "Entry",
    "EntryId",
    "Evidence",
    "Finding",
    "IllegalTransition",
    "LLMUnavailable",
    "OutboundError",
    "Param",
    "PluginError",
    "ScanEvent",
    "ScanNotFound",
    "ScanPhase",
    "ScanState",
    "SessionInfo",
    "Severity",
    "SiteMap",
    "TargetUnreachable",
    "Verdict",
    "VulnhoundError",
    "next_phase",
    "next_state",
]
