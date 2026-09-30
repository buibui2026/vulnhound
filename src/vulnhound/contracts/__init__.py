"""vulnhound 契约层：状态机纯函数与统一异常（零依赖，供所有模块消费）。"""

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
from vulnhound.contracts.state import ScanEvent, ScanPhase, ScanState, next_phase, next_state

__all__ = [
    "AuthorizationDenied",
    "IllegalTransition",
    "LLMUnavailable",
    "OutboundError",
    "PluginError",
    "ScanEvent",
    "ScanNotFound",
    "ScanPhase",
    "ScanState",
    "TargetUnreachable",
    "VulnhoundError",
    "next_phase",
    "next_state",
]
