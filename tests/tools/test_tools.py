"""tools 模块测试：权限三档路由、schema 校验先行、截断、内置工具。

权限路由矩阵（06-tools.md 测试要点）：
safe 直行 / network 拒未授权 / destructive 未显式批准拒绝 / 结果截断 / ToolCtx 归因。
"""

import json

import pytest

from vulnhound.contracts.authz import DenyReason, GuardDecision
from vulnhound.contracts.engine import BaselineResponse
from vulnhound.contracts.errors import AuthorizationDenied
from vulnhound.contracts.tools import Permission, ToolCtx, ToolResult
from vulnhound.tools.builtin import (
    GetFindingsTool,
    GetSitemapTool,
    HttpRequestTool,
    RunCheckTool,
    SubmitTriageTool,
)
from vulnhound.tools.registry import ToolRegistry
from vulnhound.tools.schema import validate_schema

CTX = ToolCtx(scan_id="s1", initiator="triage")


class FakeGate:
    """可编排的 GateKeeper 桩：记录调用，按脚本返回/抛错。"""

    def __init__(self, *, allowed: bool = True, fail_send: bool = False):
        self.allowed = allowed
        self.fail_send = fail_send
        self.checks: list = []
        self.sends: list = []

    async def check(self, req, *, ci=None):
        self.checks.append(req)
        return GuardDecision(allowed=self.allowed,
                             deny_reason=None if self.allowed else DenyReason.CHECK_NOT_ALLOWED)

    async def send(self, req, *, session=None, timeout=30.0):
        if not self.allowed or self.fail_send:
            raise AuthorizationDenied("未授权目标")  # 门卫契约：拒绝先于任何发包
        self.sends.append(req)
        return BaselineResponse(status=200, elapsed_ms=12.5, body_digest="ab16",
                                body_snippet="<html>ok</html>", headers={"server": "nginx"})

    async def request_approval(self, req):
        return req

    async def record_approval(self, decision, req):
        raise NotImplementedError


class EchoSafeTool:
    name = "echo"
    description = "回显参数"
    permission = Permission.SAFE

    def __init__(self):
        self.parameters = {
            "type": "object",
            "properties": {"msg": {"type": "string"}},
            "required": ["msg"],
        }

    async def run(self, args, ctx):
        return ToolResult(ok=True, content=args["msg"])


class BoomTool:
    name = "boom"
    description = "总是抛异常"
    permission = Permission.SAFE

    def __init__(self):
        self.parameters = {"type": "object", "properties": {}}

    async def run(self, args, ctx):
        raise RuntimeError("工具内部炸了")


class DestructiveProbeTool:
    name = "nuke"
    description = "destructive 测试桩"
    permission = Permission.DESTRUCTIVE
    check_id = "rce-destructive"
    ran = False

    def __init__(self):
        self.parameters = {
            "type": "object",
            "properties": {"url": {"type": "string"}, "payload": {"type": "string"}},
            "required": ["url"],
        }

    async def run(self, args, ctx):
        self.ran = True
        return ToolResult(ok=True, content="已执行")


def _registry(gate=None, *tools):
    reg = ToolRegistry(gate=gate)
    for t in tools:
        reg.register(t)
    return reg


# —— schema 子集校验器 ——


def test_schema_validator_subset():
    schema = {
        "type": "object",
        "properties": {
            "name": {"type": "string"},
            "n": {"type": "integer"},
            "op": {"enum": ["get", "post"]},
        },
        "required": ["name"],
    }
    assert validate_schema({"name": "x", "n": 1, "op": "get"}, schema) is None
    assert "name" in validate_schema({"n": 1}, schema)
    assert "string" in validate_schema({"name": 3}, schema)
    assert "integer" in validate_schema({"name": "x", "n": "s"}, schema)
    assert "op" in validate_schema({"name": "x", "op": "put"}, schema)


# —— 注册表：schema 先行 ——


async def test_schema_violation_short_circuits_run():
    reg = _registry(None, EchoSafeTool())
    result = await reg.run("echo", {"msg": 123}, CTX)  # 类型不符
    assert result.ok is False
    assert result.error.code == "schema"
    assert "string" in result.error.message


async def test_unknown_tool_is_execution_error():
    reg = _registry(None)
    result = await reg.run("nope", {}, CTX)
    assert result.ok is False and result.error.code == "execution"


async def test_tool_exception_becomes_execution_error():
    reg = _registry(None, BoomTool())
    result = await reg.run("boom", {}, CTX)
    assert result.ok is False and result.error.code == "execution"
    assert "炸了" in result.error.message


async def test_result_truncation():
    class LongTool(EchoSafeTool):
        name = "long"

        def __init__(self):
            super().__init__()
            self.parameters = {"type": "object", "properties": {"msg": {"type": "string"}},
                               "required": ["msg"]}

        async def run(self, args, ctx):
            return ToolResult(ok=True, content="x" * 20_000)

    reg = ToolRegistry(max_content=1000)
    tool = LongTool()
    reg.register(tool)
    result = await reg.run("long", {"msg": "x"}, CTX)
    assert result.truncated is True and len(result.content) <= 1100


def test_schemas_in_openai_format():
    reg = _registry(None, EchoSafeTool(), BoomTool())
    schemas = reg.schemas(["echo"])
    assert schemas == [{"type": "function", "function": {
        "name": "echo", "description": "回显参数", "parameters": reg.get("echo").parameters}}]


# —— 权限路由矩阵 ——


async def test_safe_tool_runs_directly_without_gate():
    reg = _registry(None, EchoSafeTool())  # 无 gate 也必须能跑 safe 工具
    result = await reg.run("echo", {"msg": "hi"}, CTX)
    assert result.ok and result.content == "hi"


async def test_network_tool_routes_through_gatekeeper():
    gate = FakeGate()
    reg = _registry(gate, HttpRequestTool(gate))
    result = await reg.run("http_request",
                           {"method": "GET", "url": "http://localhost:8080/vulnerabilities/"}, CTX)
    assert result.ok
    assert len(gate.sends) == 1
    sent = gate.sends[0]
    assert sent.url == "http://localhost:8080/vulnerabilities/"
    assert sent.initiator == "tool:http_request"  # ToolCtx 归因
    assert sent.scan_id == "s1"
    assert json.loads(result.content)["status"] == 200


async def test_network_tool_denied_when_unauthorized():
    gate = FakeGate(allowed=False)
    reg = _registry(gate, HttpRequestTool(gate))
    result = await reg.run("http_request",
                           {"method": "GET", "url": "http://evil.example/x"}, CTX)
    assert result.ok is False and result.error.code == "denied"
    assert gate.sends == []  # 拒绝即零发包（门卫契约在本层的投影）


async def test_destructive_requires_explicit_check_approval():
    gate = FakeGate(allowed=False)
    tool = DestructiveProbeTool()
    reg = _registry(gate, tool)
    result = await reg.run("nuke", {"url": "http://t/x", "payload": "p"}, CTX)
    assert result.ok is False and result.error.code == "denied"
    assert tool.ran is False
    assert gate.checks[0].check_id == "rce-destructive"  # check_id 归因


async def test_destructive_runs_when_explicitly_approved():
    gate = FakeGate(allowed=True)
    tool = DestructiveProbeTool()
    reg = _registry(gate, tool)
    result = await reg.run("nuke", {"url": "http://t/x"}, CTX)
    assert result.ok and tool.ran


# —— 内置工具 ——


async def test_run_check_unwired_is_execution_error():
    result = await RunCheckTool().run({"check_id": "sqli", "entry_id": "s1:e1"}, CTX)
    assert result.ok is False and result.error.code == "execution"


async def test_run_check_forwards_to_runner():
    seen = []

    async def runner(check_id, entry_id, ctx):
        seen.append((check_id, entry_id, ctx.scan_id))
        return ToolResult(ok=True, content="1 finding")

    result = await RunCheckTool(runner).run({"check_id": "sqli", "entry_id": "s1:e1"}, CTX)
    assert result.ok and seen == [("sqli", "s1:e1", "s1")]


async def test_get_sitemap_digest():
    from vulnhound.contracts.engine import Entry, SiteMap

    sitemap = SiteMap(target_id="t1", entries=[
        Entry(id="s1:e1", url="http://t/?id=1", method="GET", entry_type="url"),
    ], stats={"pages_crawled": 1})
    provider_calls = []

    async def provider(scan_id):
        provider_calls.append(scan_id)
        return sitemap

    result = await GetSitemapTool(provider).run({"scan_id": "s1"}, CTX)
    assert result.ok and provider_calls == ["s1"]
    assert "s1:e1" in result.content and "http://t/?id=1" in result.content


async def test_get_findings_filters_status():
    from vulnhound.contracts.results import Finding

    async def provider(scan_id, statuses):
        return [Finding(id="f1", scan_id=scan_id, check_id="c", entry_id="e",
                        severity="high", status=(statuses or ["?"])[0])]

    result = await GetFindingsTool(provider).run({"scan_id": "s1", "status": "confirmed"}, CTX)
    assert result.ok
    assert json.loads(result.content)[0]["status"] == "confirmed"


async def test_submit_triage_validates_verdict():
    submitted = []

    async def submit(finding_id, verdict, reason):
        submitted.append((finding_id, verdict, reason))

    tool = SubmitTriageTool(submit)
    result = await tool.run({"finding_id": "f1", "verdict": "false_positive",
                             "reason": "WAF 页"}, CTX)
    assert result.ok and submitted == [("f1", "false_positive", "WAF 页")]

    reg = _registry(None, tool)
    bad = await reg.run("submit_triage", {"finding_id": "f1", "verdict": "maybe",
                                          "reason": "x"}, CTX)
    assert bad.error.code == "schema" and submitted == [("f1", "false_positive", "WAF 页")]


@pytest.mark.parametrize("tool_name", ["http_request", "run_check"])
def test_builtin_network_permissions(tool_name):
    gate = FakeGate()
    tools = {"http_request": HttpRequestTool(gate), "run_check": RunCheckTool()}
    assert tools[tool_name].permission is Permission.NETWORK


# —— 评审修复：network 档的模块级保证 ——


async def test_network_tool_denied_without_gate():
    """注册表保证：无 GateKeeper 时 network 工具一律拒绝（不依赖工具自觉）。"""
    gate = FakeGate()
    reg = _registry(None, HttpRequestTool(gate))  # 注册表未注入 gate
    result = await reg.run("http_request",
                           {"method": "GET", "url": "http://localhost:8080/"}, CTX)
    assert result.ok is False and result.error.code == "denied"
    assert gate.sends == []
