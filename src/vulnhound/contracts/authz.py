"""授权域契约：授权清单与出站门卫的判定类型（docs/contracts/01 §3）。"""

from datetime import datetime
from enum import Enum
from typing import Literal

from pydantic import BaseModel


class Scope(BaseModel):
    """授权范围：排除路径与 per-target 限速。"""

    exclude_paths: list[str] = []
    max_rate: int = 5  # req/s，per-target 令牌桶


class AuthorizationRecord(BaseModel):
    """授权清单条目：target_pattern 命中即生效，过期即失效。"""

    target_pattern: str  # 如 http://localhost:8080/*
    scope: Scope = Scope()
    allowed_check_ids: list[str] | Literal["all"]  # "all" 必须显式写
    expires_at: datetime
    approved_by: str  # 如 "api:yangkun"
    notes: str | None = None


class ApprovalRequest(BaseModel):
    """AuthGuard → API → 工程师 的审批单（GET /scans/{id}/approval）。"""

    target: str
    scope: Scope
    requested_check_ids: list[str]  # 来自 vulndb 目录
    expires_options: list[int]  # 可选有效期（天）


class ApprovalDecision(BaseModel):
    """工程师决策：可以只批部分检测项。"""

    approved: bool
    approved_check_ids: list[str]
    ttl_days: int = 30


class OutboundRequest(BaseModel):
    """所有出站请求的门卫入参。initiator 用于 trace 归因，scan_id 关联取证链。"""

    url: str
    method: str
    check_id: str | None = None
    initiator: str  # "detector:sqli-error" / "tool:http_request" / "mcp:nmap"
    scan_id: str = ""  # probe/detector 出站关联的扫描（trace 归因）
    # —— A 线兼容新增（M3 前置）：POST 型检测（form 注入 / 文件上传）的请求体 ——
    # 带默认值=兼容变更（§8）；M3 起由 auth.send 消费，GET 型链路不受影响。
    body: str | None = None  # 表单编码或 multipart 整体文本
    content_type: str | None = None  # body 对应的 Content-Type
    # —— M3 兼容新增：请求级附加头（B 线 http_request 工具 / 登录执行器携带 Cookie）——
    headers: dict[str, str] = {}  # 与会话头合并，请求级优先


class DenyReason(str, Enum):
    """拒绝原因：CI 模式 fail-closed；RATE_LIMITED 附 retry_after_ms。

    成员值与 docs/contracts/01 §3 逐字一致；命名沿用 state.py 的
    大写成员 + 小写值约定（M0 计划全部测试以大写访问）。
    """

    UNAUTHORIZED = "unauthorized"  # 未命中清单
    EXPIRED = "expired"
    CHECK_NOT_ALLOWED = "check_not_allowed"  # 检测项不在白名单
    CI_MODE = "ci_mode"  # CI 模式且未预授权
    RATE_LIMITED = "rate_limited"  # 需等待（附 retry_after_ms）


class GuardDecision(BaseModel):
    """门卫判定：放行前先落 http_trace 拿到 trace_id。"""

    allowed: bool
    trace_id: str | None = None
    deny_reason: DenyReason | None = None
    retry_after_ms: int | None = None
