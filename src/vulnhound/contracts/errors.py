"""vulnhound 统一异常层级：所有领域异常都继承 VulnhoundError。"""


class VulnhoundError(Exception):
    """vulnhound 领域异常基类。"""


class IllegalTransition(VulnhoundError):
    """非法状态迁移：当前状态不接受该事件。"""

    def __init__(self, current: str, event: str):
        super().__init__(f"非法状态迁移: {current} + {event}")
        self.current = current
        self.event = event


class AuthorizationDenied(VulnhoundError):
    """授权被拒（清单未命中且无人批准 / CI 模式 fail-closed）。"""

    def __init__(self, reason: str):
        super().__init__(f"授权拒绝: {reason}")
        self.reason = reason


class ScanNotFound(VulnhoundError):
    """scan_id 不存在。"""


class TargetUnreachable(VulnhoundError):
    """目标不可达。"""


class PluginError(VulnhoundError):
    """检测器/工具插件缺陷。"""


class LLMUnavailable(VulnhoundError):
    """LLM 服务重试后仍不可用。"""


class OutboundError(VulnhoundError):
    """出站请求（经门卫重试后）失败。"""


class StoreCorrupted(VulnhoundError):
    """存储库损坏或来自不兼容的更新版本：fail-fast 拒绝运行。"""
