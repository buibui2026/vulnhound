"""§3 工具接缝契约测试：B 线实现 = ToolRegistry + HttpRequestTool（经 FakeGate）。

继承 tests/contracts/bases.py 的套件，实现方逐条替换 skip 为真实断言。
"""

import asyncio

from tests.contracts import bases
from tests.tools.test_tools import CTX, FakeGate
from vulnhound.contracts.protocols import Tool
from vulnhound.tools.builtin import HttpRequestTool
from vulnhound.tools.registry import ToolRegistry

_ARGS = {"method": "GET", "url": "http://localhost:8080/vulnerabilities/"}


def _make_registry(gate: FakeGate) -> ToolRegistry:
    reg = ToolRegistry(gate=gate)
    reg.register(HttpRequestTool(gate))
    return reg


class TestHttpRequestToolContract(bases.ToolContractTest):

    def make_sut(self) -> Tool:
        return HttpRequestTool(FakeGate())

    def test_schema_validation_first(self):
        """参数先过 JSON Schema 校验，失败立即返回 ToolError(code="schema")。"""
        reg = _make_registry(FakeGate())
        bad = asyncio.run(reg.run("http_request", {"method": "POST"}, CTX))  # 缺 url
        assert bad.ok is False and bad.error is not None and bad.error.code == "schema"

    def test_permission_routing(self):
        """safe 直行；network 经 GateKeeper；destructive 需白名单显式授权。"""
        # network：经 GateKeeper（放行时 send 收到 OutboundRequest，拒绝时零发包）
        ok_gate = FakeGate()
        reg = _make_registry(ok_gate)
        ok = asyncio.run(reg.run("http_request", _ARGS, CTX))
        assert ok.ok and len(ok_gate.sends) == 1
        assert ok_gate.sends[0].initiator == "tool:http_request"

        deny_gate = FakeGate(allowed=False)
        denied = asyncio.run(_make_registry(deny_gate).run("http_request", _ARGS, CTX))
        assert denied.ok is False and denied.error.code == "denied"
        assert deny_gate.sends == []

        # safe 直行 / destructive 显式授权：矩阵断言见 tests/tools/test_tools.py
        #（同一注册表实现，此处不重复覆盖网络档之外的档位）。

    def test_never_raises(self):
        """执行失败以 ToolResult 返回，不向调用方抛异常。"""
        gate = FakeGate()
        gate.fail_send = True  # 让 send 抛 AuthorizationDenied
        reg = _make_registry(gate)
        result = asyncio.run(reg.run("http_request", _ARGS, CTX))
        assert result.ok is False and result.error.code == "denied"

        class _CrashTool(HttpRequestTool):
            async def run(self, args, ctx):
                raise RuntimeError("工具内部崩溃")

        reg2 = ToolRegistry(gate=FakeGate())
        reg2.register(_CrashTool(FakeGate()))
        result2 = asyncio.run(reg2.run("http_request", _ARGS, CTX))
        assert result2.ok is False and result2.error.code == "execution"
