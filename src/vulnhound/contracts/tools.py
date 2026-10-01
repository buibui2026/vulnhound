"""工具域契约：agent 工具的统一调用上下文与结果（docs/contracts/01 §4）。"""

from enum import Enum
from typing import Literal

from pydantic import BaseModel


class Permission(str, Enum):
    """工具权限等级：NETWORK 经 AuthGuard，DESTRUCTIVE 需显式授权。

    成员值与 docs/contracts/01 §4 逐字一致；命名沿用 state.py 的
    大写成员 + 小写值约定（与 DenyReason 统一）。
    """

    SAFE = "safe"  # 纯读本地
    NETWORK = "network"  # 出站，经 AuthGuard
    DESTRUCTIVE = "destructive"  # 目标侧写入，需显式授权


class ToolCtx(BaseModel):
    """工具调用上下文：scan + 发起 agent（trace 归因）。"""

    scan_id: str
    initiator: str  # agent 角色名（trace 归因）


class ToolError(BaseModel):
    code: Literal["schema", "denied", "timeout", "execution"]
    message: str


class ToolResult(BaseModel):
    """工具执行结果：content 恒为给 LLM 的文本。"""

    ok: bool
    content: str  # 给 LLM 的文本（JSON 序列化或摘要）
    error: ToolError | None = None
    truncated: bool = False  # 超长截断保护上下文
    trace_id: str | None = None  # network 工具关联 http_trace
