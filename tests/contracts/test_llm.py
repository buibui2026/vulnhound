"""§4 LLM 接缝契约测试：B 线实现 = OpenAICompatibleClient（httpx MockTransport）。"""

import httpx

from tests.contracts import bases
from vulnhound.agents.llm import OpenAICompatibleClient
from vulnhound.contracts.errors import LLMUnavailable
from vulnhound.contracts.llm import LLMMessage


def _client(statuses: list[int]) -> tuple[OpenAICompatibleClient, list]:
    attempts = []

    def handler(request: httpx.Request) -> httpx.Response:
        attempts.append(1)
        code = statuses[min(len(attempts) - 1, len(statuses) - 1)]
        body = {"choices": [{"message": {"role": "assistant", "content": "ok"},
                             "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 3, "completion_tokens": 2}}
        return httpx.Response(code, json=body)

    http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    return OpenAICompatibleClient("https://llm.example/v1", "k", "m",
                                  http=http, backoff_base=0), attempts


class TestOpenAIClientContract(bases.LLMClientContractTest):

    def make_sut(self) -> OpenAICompatibleClient:
        client, _ = _client([200])
        return client

    def test_retries_then_raises_llm_unavailable(self):
        """网络/5xx 指数退避重试 2 次后抛 LLMUnavailable（agents 走降级路径）。"""
        import asyncio

        client, attempts = _client([503, 503, 503])
        try:
            asyncio.run(client.complete([LLMMessage(role="user", content="x")]))
            raise AssertionError("应抛 LLMUnavailable")
        except LLMUnavailable:
            pass
        assert len(attempts) == 3

    def test_usage_backfilled(self):
        """usage 必须回填（预算熔断与 agent_traces 依赖它）。"""
        import asyncio

        client, _ = _client([200])
        resp = asyncio.run(client.complete([LLMMessage(role="user", content="x")]))
        assert resp.usage.prompt_tokens == 3 and resp.usage.completion_tokens == 2
