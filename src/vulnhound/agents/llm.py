"""OpenAICompatibleClient：LLMClient 协议实现（chat.completions，OpenAI 兼容）。

错误语义（docs/contracts/02 §4）：网络错误/5xx 指数退避重试 2 次后抛
LLMUnavailable（agents 走降级路径）；4xx 客户端错误不可重试，直接抛；
usage 必须回填（预算熔断与 agent_traces 依赖它）。
"""

import asyncio

import httpx

from vulnhound.contracts.errors import LLMUnavailable
from vulnhound.contracts.llm import LLMMessage, LLMResponse, ToolCall, Usage
from vulnhound.contracts.protocols import LLMClient

_FINISH_REASONS = ("stop", "tool_calls", "length")


class OpenAICompatibleClient(LLMClient):
    """唯一 LLM 出口的真实现；可配 base_url/api_key/model（任意兼容服务）。"""

    def __init__(self, base_url: str, api_key: str, model: str, *,
                 timeout: float = 60.0, backoff_base: float = 0.5,
                 http: httpx.AsyncClient | None = None):
        self._base_url = base_url.rstrip("/")
        self._api_key = api_key
        self._model = model
        self._backoff_base = backoff_base
        self._http = http if http is not None else httpx.AsyncClient(timeout=timeout)
        self._owns_http = http is None

    async def aclose(self) -> None:
        if self._owns_http:
            await self._http.aclose()

    async def complete(
        self,
        messages: list[LLMMessage],
        *,
        tools: list[dict] | None = None,
        model: str | None = None,
        max_tokens: int | None = None,
    ) -> LLMResponse:
        payload: dict = {
            "model": model or self._model,
            "messages": [self._wire(m) for m in messages],
        }
        if tools:
            payload["tools"] = tools
        if max_tokens is not None:
            payload["max_tokens"] = max_tokens

        url = f"{self._base_url}/chat/completions"
        headers = {"Authorization": f"Bearer {self._api_key}"}
        last_error = "未知错误"
        for attempt in range(3):  # 1 次初始 + 2 次重试（指数退避）
            try:
                resp = await self._http.post(url, json=payload, headers=headers)
            except httpx.HTTPError as e:
                last_error = f"网络错误: {e}"
                if attempt < 2:
                    await asyncio.sleep(self._backoff_base * (2 ** attempt))
                    continue
                raise LLMUnavailable(last_error) from e
            if resp.status_code >= 500:
                last_error = f"服务端错误 {resp.status_code}"
                if attempt < 2:
                    await asyncio.sleep(self._backoff_base * (2 ** attempt))
                    continue
                raise LLMUnavailable(f"重试后仍失败: {last_error}")
            if resp.status_code >= 400:
                raise LLMUnavailable(f"客户端错误 {resp.status_code}: {resp.text[:200]}")
            try:
                return self._parse(resp.json())
            except (KeyError, IndexError, TypeError, ValueError) as e:
                # 2xx 但结构异常（如错误体混入）：按不可用降级，不炸穿 phase
                raise LLMUnavailable(
                    f"响应结构异常（缺 {e}）: {resp.text[:120]}") from e
        raise LLMUnavailable(last_error)  # 不可达

    @staticmethod
    def _wire(m: LLMMessage) -> dict:
        """LLMMessage → OpenAI wire 格式（ToolCall 从平面结构还原为嵌套 function 格式）。"""
        d: dict = {"role": m.role}
        if m.content is not None:
            d["content"] = m.content
        elif m.role == "assistant":
            d["content"] = None  # assistant + tool_calls 时 content 必须显式 null
        if m.tool_call_id is not None:
            d["tool_call_id"] = m.tool_call_id
        if m.tool_calls:
            d["tool_calls"] = [
                {"id": tc.id, "type": "function",
                 "function": {"name": tc.name, "arguments": tc.arguments}}
                for tc in m.tool_calls
            ]
        if m.role == "assistant" and m.reasoning:
            # 思维链模型（deepseek-v4-flash 等）要求 reasoning_content 随历史回传
            d["reasoning_content"] = m.reasoning
        return d

    @staticmethod
    def _parse(data: dict) -> LLMResponse:
        choice = data["choices"][0]
        message = choice.get("message") or {}
        finish = choice.get("finish_reason")
        if finish not in _FINISH_REASONS:
            finish = "stop"
        tool_calls = [
            ToolCall(
                id=tc.get("id", ""),
                name=tc["function"]["name"],
                arguments=tc["function"].get("arguments") or "{}",
            )
            for tc in message.get("tool_calls") or []
        ]
        usage = data.get("usage") or {}
        return LLMResponse(
            content=message.get("content"),
            tool_calls=tool_calls or None,
            finish_reason=finish,
            usage=Usage(
                prompt_tokens=int(usage.get("prompt_tokens", 0)),
                completion_tokens=int(usage.get("completion_tokens", 0)),
            ),
            reasoning=message.get("reasoning_content"),
        )
