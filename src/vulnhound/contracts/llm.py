"""LLM 域契约：agent 与 LLM 供应商之间的消息/响应类型（docs/contracts/01 §5）。"""

from typing import Literal

from pydantic import BaseModel


class ToolCall(BaseModel):
    """LLM 发起的工具调用：arguments 为 JSON 字符串。"""

    id: str
    name: str
    arguments: str  # JSON 字符串


class LLMMessage(BaseModel):
    """对话消息：assistant 可带 tool_calls，tool 角色带 tool_call_id。

    reasoning：思维链模型（如 deepseek-v4-flash）的 reasoning_content，
    下一轮请求必须原样回传给 API，否则 422。
    """

    role: Literal["system", "user", "assistant", "tool"]
    content: str | None = None
    tool_calls: list[ToolCall] | None = None
    tool_call_id: str | None = None
    reasoning: str | None = None


class Usage(BaseModel):
    prompt_tokens: int
    completion_tokens: int


class LLMResponse(BaseModel):
    """LLM 单次响应：finish_reason 驱动 agent 循环。

    reasoning：思维链内容，由 session 转存进 assistant LLMMessage 回传。
    """

    content: str | None
    tool_calls: list[ToolCall] | None = None
    finish_reason: Literal["stop", "tool_calls", "length"]
    usage: Usage
    reasoning: str | None = None
