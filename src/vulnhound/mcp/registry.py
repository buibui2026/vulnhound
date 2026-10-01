"""McpRegistry：server 注册/发现/摘除（stdio）。挂载需显式信任确认（07-mcp.md 信任边界）。

MVP 为进程内注册表（POST /mcps 的持久化由 service 层接线，Store 协议未含
MCP 注册表方法——扩展契约需 @ 对应线 owner 同步，不在 B 线单方添加）。
"""

import logging
from dataclasses import dataclass, field

from vulnhound.contracts.errors import PluginError
from vulnhound.contracts.protocols import Tool
from vulnhound.mcp.adapter import MCPTool
from vulnhound.mcp.client import McpServerStatus, McpStdioClient

logger = logging.getLogger(__name__)


@dataclass
class ServerInfo:
    name: str
    command: list[str]
    status: McpServerStatus
    tool_names: list[str] = field(default_factory=list)


class McpRegistry:
    """挂/摘 MCP server 不影响核心扫描（可插拔）。"""

    def __init__(self, *, call_timeout: float = 30.0):
        self._call_timeout = call_timeout
        self._servers: dict[str, tuple[McpStdioClient, list[MCPTool]]] = {}

    async def register(self, name: str, command: list[str], *,
                       trusted: bool) -> list[Tool]:
        """启动 + 发现工具；失败不入池、告警但不抛（不阻塞扫描）。"""
        if not trusted:
            raise PluginError(f"挂载 MCP server 需要显式信任确认: {name}")
        if name in self._servers:
            await self.remove(name)
        client = McpStdioClient(command, call_timeout=self._call_timeout)
        try:
            await client.start()
            specs = await client.list_tools()
        except PluginError as e:
            logger.warning("MCP server 不可达，工具不入池（不阻塞扫描）: %s → %s", name, e)
            self._servers[name] = (client, [])
            return []
        tools = [MCPTool(client, spec) for spec in specs]
        self._servers[name] = (client, tools)
        return list(tools)

    def servers(self) -> list[ServerInfo]:
        return [
            ServerInfo(
                name=name,
                command=client.command,
                status=client.status,
                tool_names=[t.name for t in tools],
            )
            for name, (client, tools) in sorted(self._servers.items())
        ]

    def tools(self) -> list[Tool]:
        return [
            t
            for client, tools in self._servers.values()
            if client.status is McpServerStatus.AVAILABLE
            for t in tools
        ]

    def tools_of(self, name: str) -> list[Tool]:
        """单个 server 的工具（摘除时从工具池反向移除用）。"""
        entry = self._servers.get(name)
        return list(entry[1]) if entry is not None else []

    async def remove(self, name: str) -> None:
        entry = self._servers.pop(name, None)
        if entry is not None:
            await entry[0].stop()

    async def aclose(self) -> None:
        """关停全部子进程（runtime aclose 调用；不清理则 stdio 子进程残留）。"""
        for name in list(self._servers):
            await self.remove(name)
