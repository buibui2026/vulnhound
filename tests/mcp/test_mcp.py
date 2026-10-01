"""mcp 模块测试：stdio 客户端、权限映射、适配器、注册表、生命周期（07-mcp.md）。

用 echo 型测试 server（tests/mcp/echo_server.py）走通 add→list→调用；
负向：不可达 server 不阻塞、无注解默认 network、崩溃重启一次。
"""

import sys
from pathlib import Path

import pytest

from vulnhound.contracts.errors import PluginError
from vulnhound.contracts.protocols import Tool
from vulnhound.contracts.tools import Permission, ToolCtx
from vulnhound.mcp.adapter import MCPTool, map_permission
from vulnhound.mcp.client import McpStdioClient, McpTimeout, McpUnavailable
from vulnhound.mcp.registry import McpRegistry, McpServerStatus

ECHO_SERVER = Path(__file__).parent / "echo_server.py"
CTX = ToolCtx(scan_id="s1", initiator="recon")


def _echo_command(mode: str = "normal") -> list[str]:
    script = (
        f"import os,sys; os.environ['ECHO_MODE']={mode!r}; "
        f"sys.argv=['echo']; exec(open({str(ECHO_SERVER)!r}).read())"
    )
    return [sys.executable, "-c", script]


def _client(mode: str = "normal", **kw) -> McpStdioClient:
    return McpStdioClient(_echo_command(mode), **kw)


# —— 权限映射 ——


def test_readonly_hint_maps_safe():
    assert map_permission({"readOnlyHint": True}) is Permission.SAFE
    assert map_permission({}) is Permission.NETWORK  # 无注解默认保守
    assert map_permission(None) is Permission.NETWORK


# —— 客户端：initialize + tools/list ——


async def test_client_initialize_and_list_tools():
    async with _client() as client:
        tools = await client.list_tools()
    names = {t["name"] for t in tools}
    assert names == {"echo", "probe"}
    echo = next(t for t in tools if t["name"] == "echo")
    assert echo["annotations"]["readOnlyHint"] is True


async def test_client_call_echo():
    async with _client() as client:
        result = await client.call("echo", {"message": "hi"})
    assert result["isError"] is False
    assert result["content"][0]["text"] == "echo: hi"


async def test_client_call_timeout():
    client = _client("slow", call_timeout=0.3)
    await client.start()
    with pytest.raises(McpTimeout, match="超时"):
        await client.call("echo", {"message": "x"})
    assert client.status is McpServerStatus.AVAILABLE  # 超时不判死 server
    await client.stop()


async def test_client_crash_restarts_once_then_unavailable():
    client = _client("crash-on-call")
    await client.start()
    assert await client.list_tools()  # 启动期正常
    with pytest.raises(McpUnavailable):  # 第一次崩溃 → 重启一次 → 再崩 → 不可用
        await client.call("echo", {"message": "x"})
    assert client.status is McpServerStatus.UNAVAILABLE
    await client.stop()


async def test_client_bad_command_fails_fast():
    client = McpStdioClient([sys.executable, "-c", "import sys; sys.exit(3)"])
    with pytest.raises(PluginError):
        await client.start()


# —— 适配器（MCP 工具 → Tool 协议）——


async def test_adapter_satisfies_tool_protocol_and_routes():
    async with _client() as client:
        spec = next(t for t in await client.list_tools() if t["name"] == "echo")
        tool = MCPTool(client, spec)
        assert isinstance(tool, Tool)
        assert tool.permission is Permission.SAFE
        assert tool.parameters["required"] == ["message"]
        result = await tool.run({"message": "适配"}, CTX)
    assert result.ok and result.content == "echo: 适配"


async def test_adapter_probe_defaults_network():
    async with _client() as client:
        spec = next(t for t in await client.list_tools() if t["name"] == "probe")
        assert MCPTool(client, spec).permission is Permission.NETWORK


async def test_adapter_error_result_never_raises():
    async with _client() as client:
        spec = next(t for t in await client.list_tools() if t["name"] == "echo")
        tool = MCPTool(client, spec)
        result = await tool.run({"message": "x", "bogus": 1}, CTX)  # server 忽略多余参数
        assert result.ok
        bad = await tool.run({}, CTX)  # 缺 message：server 端 echo 空串，仍 ok
        assert bad.ok  # schema 层由 ToolRegistry 把关，适配器不重复校验


# —— 注册表 ——


async def test_registry_add_list_call_remove():
    reg = McpRegistry()
    tools = await reg.register("echo-mcp", _echo_command(), trusted=True)
    assert {t.name for t in tools} == {"echo", "probe"}

    info = reg.servers()
    assert info[0].name == "echo-mcp"
    assert info[0].status is McpServerStatus.AVAILABLE

    result = await tools[0].run({"message": "reg"}, CTX)
    assert result.ok and result.content == "echo: reg"

    await reg.remove("echo-mcp")
    assert reg.tools() == []


async def test_registry_requires_trust_confirmation():
    reg = McpRegistry()
    with pytest.raises(PluginError, match="信任"):
        await reg.register("echo-mcp", _echo_command(), trusted=False)


async def test_registry_unreachable_server_not_blocking():
    reg = McpRegistry()
    tools = await reg.register("dead", [sys.executable, "-c", "import sys; sys.exit(9)"],
                               trusted=True)
    assert tools == []  # 失败不入池、不抛异常（挂载失败不阻塞核心扫描）
    assert reg.servers()[0].status is McpServerStatus.FAILED
    assert reg.tools() == []
