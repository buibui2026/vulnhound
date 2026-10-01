"""engine 测试共用：响应工厂 + 脚本化 GateSender（记录请求、按规则返回）。

不以 test_ 开头，pytest 不收集。
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable

from vulnhound.contracts.authz import OutboundRequest
from vulnhound.contracts.engine import BaselineResponse


def resp(
    status: int = 200, body: str = "", elapsed_ms: float = 10.0, headers: dict | None = None
) -> BaselineResponse:
    return BaselineResponse(
        status=status,
        elapsed_ms=elapsed_ms,
        body_digest=hashlib.sha256(body.encode()).hexdigest()[:16],
        body_snippet=body,
        headers=headers if headers is not None else {"content-type": "text/html"},
    )


Predicate = Callable[[OutboundRequest], bool]
Provider = Callable[[OutboundRequest], BaselineResponse]


class ScriptedSend:
    """按注册顺序首个命中的规则返回响应/抛异常；全部请求留痕供断言。

    response 可为 BaselineResponse / Exception / 入参→响应的 Provider
    （Provider 用于"页面反射实际输入"这类依赖请求内容的场景）。
    """

    def __init__(self) -> None:
        self.requests: list[OutboundRequest] = []
        self._rules: list[tuple[Predicate, BaselineResponse | Exception | Provider]] = []

    def on(
        self, match: str | Predicate, response: BaselineResponse | Exception | Provider
    ) -> ScriptedSend:
        pred: Predicate = (lambda r: match in r.url) if isinstance(match, str) else match
        self._rules.append((pred, response))
        return self

    def urls(self) -> list[str]:
        return [r.url for r in self.requests]

    async def __call__(self, req: OutboundRequest) -> BaselineResponse:
        self.requests.append(req)
        for pred, response in self._rules:
            if pred(req):
                if isinstance(response, Exception):
                    raise response
                if callable(response) and not isinstance(response, BaselineResponse):
                    return response(req)
                return response
        return resp(body="<html>default</html>")
