"""OpenAICompatibleClient 测试：请求/响应映射、重试→LLMUnavailable、usage 回填。

全部经 httpx.MockTransport（无真实网络）。
"""

import json

import httpx
import pytest

from vulnhound.agents.llm import OpenAICompatibleClient
from vulnhound.contracts.errors import LLMUnavailable
from vulnhound.contracts.llm import LLMMessage


def _make_client(handler, **kw) -> tuple[OpenAICompatibleClient, httpx.AsyncClient]:
    http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    return OpenAICompatibleClient("https://llm.example/v1", "sk-test", "gpt-x",
                                  http=http, backoff_base=0, **kw), http


def _ok_body(content="ok", finish="stop", tool_calls=None, usage=None):
    message = {"role": "assistant", "content": content}
    if tool_calls:
        message["tool_calls"] = [
            {"id": tc[0], "type": "function",
             "function": {"name": tc[1], "arguments": tc[2]}}
            for tc in tool_calls
        ]
    return {"choices": [{"message": message, "finish_reason": finish}],
            "usage": usage if usage is not None else {"prompt_tokens": 11, "completion_tokens": 7}}


async def test_success_maps_response_and_usage():
    captured = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["auth"] = request.headers.get("Authorization")
        captured["path"] = request.url.path
        captured["payload"] = json.loads(request.content)
        return httpx.Response(200, json=_ok_body())

    client, http = _make_client(handler)
    resp = await client.complete([LLMMessage(role="user", content="hi")])
    await http.aclose()

    assert captured["path"] == "/v1/chat/completions"
    assert captured["auth"] == "Bearer sk-test"
    assert captured["payload"]["model"] == "gpt-x"
    assert captured["payload"]["messages"] == [{"role": "user", "content": "hi"}]
    assert resp.content == "ok" and resp.finish_reason == "stop"
    assert resp.usage.prompt_tokens == 11 and resp.usage.completion_tokens == 7


async def test_tool_calls_mapping():
    def handler(request):
        return httpx.Response(200, json=_ok_body(
            content=None, finish="tool_calls",
            tool_calls=[("call_1", "http_request", '{"method":"GET","url":"http://t/"}')]))

    client, http = _make_client(handler)
    resp = await client.complete([LLMMessage(role="user", content="go")], tools=[{"type": "function", "function": {"name": "http_request", "parameters": {}}}])
    await http.aclose()

    assert resp.finish_reason == "tool_calls"
    assert resp.tool_calls and resp.tool_calls[0].name == "http_request"
    assert json.loads(resp.tool_calls[0].arguments)["url"] == "http://t/"


async def test_usage_backfilled_when_api_omits():
    def handler(request):
        body = _ok_body(usage=None)
        body.pop("usage")
        return httpx.Response(200, json=body)

    client, http = _make_client(handler)
    resp = await client.complete([LLMMessage(role="user", content="x")])
    await http.aclose()
    assert resp.usage.prompt_tokens == 0 and resp.usage.completion_tokens == 0


async def test_retries_on_5xx_then_succeeds():
    attempts = []

    def handler(request):
        attempts.append(request)
        if len(attempts) < 3:
            return httpx.Response(500, text="boom")
        return httpx.Response(200, json=_ok_body())

    client, http = _make_client(handler)
    resp = await client.complete([LLMMessage(role="user", content="x")])
    await http.aclose()
    assert resp.content == "ok" and len(attempts) == 3


async def test_raises_llm_unavailable_after_two_retries():
    attempts = []

    def handler(request):
        attempts.append(request)
        return httpx.Response(503, text="down")

    client, http = _make_client(handler)
    with pytest.raises(LLMUnavailable):
        await client.complete([LLMMessage(role="user", content="x")])
    await http.aclose()
    assert len(attempts) == 3  # 1 次初始 + 2 次重试


async def test_raises_llm_unavailable_on_transport_error():
    def handler(request):
        raise httpx.ConnectError("no route")

    client, http = _make_client(handler)
    with pytest.raises(LLMUnavailable):
        await client.complete([LLMMessage(role="user", content="x")])
    await http.aclose()


async def test_4xx_no_retry():
    attempts = []

    def handler(request):
        attempts.append(request)
        return httpx.Response(401, text="bad key")

    client, http = _make_client(handler)
    with pytest.raises(LLMUnavailable, match="401"):
        await client.complete([LLMMessage(role="user", content="x")])
    await http.aclose()
    assert len(attempts) == 1  # 客户端错误不可重试
