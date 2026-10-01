"""mcp 模块：MCP client（stdio）——外部工具经 Tool 协议并入工具池（07-mcp.md）。"""

from vulnhound.mcp.adapter import EMPTY_SCHEMA, MCPTool, map_permission
from vulnhound.mcp.client import (
    PROTOCOL_VERSION,
    McpServerStatus,
    McpStdioClient,
    McpTimeout,
    McpUnavailable,
)
from vulnhound.mcp.registry import McpRegistry, ServerInfo

__all__ = [
    "EMPTY_SCHEMA",
    "PROTOCOL_VERSION",
    "MCPTool",
    "McpRegistry",
    "McpServerStatus",
    "McpStdioClient",
    "McpTimeout",
    "McpUnavailable",
    "ServerInfo",
    "map_permission",
]
