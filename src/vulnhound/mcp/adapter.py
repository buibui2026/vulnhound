"""MCP→Tool 协议适配：外部 server 工具以同协议并入工具池（07-mcp.md）。

权限映射（保守默认）：annotations.readOnlyHint → safe；无注解 → network。
"""

from vulnhound.contracts.errors import PluginError
from vulnhound.contracts.protocols import ToolCtx
from vulnhound.contracts.tools import Permission, ToolError, ToolResult
from vulnhound.mcp.client import McpStdioClient, McpTimeout, McpUnavailable

EMPTY_SCHEMA = {"type": "object", "properties": {}}


def map_permission(annotations: dict | None) -> Permission:
    if annotations and annotations.get("readOnlyHint"):
        return Permission.SAFE
    return Permission.NETWORK  # 无注解默认保守（07-mcp.md 关键设计）


class MCPTool:
    """实现 Tool 协议：把单个 MCP server 工具转发给 agents 工具池。"""

    def __init__(self, client: McpStdioClient, spec: dict):
        self._client = client
        self.name = spec["name"]
        self.description = spec.get("description", "")
        self.parameters = spec.get("inputSchema") or EMPTY_SCHEMA
        self.permission = map_permission(spec.get("annotations"))

    async def run(self, args: dict, ctx: ToolCtx) -> ToolResult:
        try:
            result = await self._client.call(self.name, args)
        except McpTimeout as e:
            return ToolResult(ok=False, content=str(e),
                              error=ToolError(code="timeout", message=str(e)))
        except McpUnavailable as e:
            return ToolResult(ok=False, content=str(e),
                              error=ToolError(code="execution", message=str(e)))
        except PluginError as e:
            return ToolResult(ok=False, content=str(e),
                              error=ToolError(code="execution", message=str(e)))
        text = "\n".join(
            block.get("text", "") for block in result.get("content", [])
            if block.get("type") == "text"
        )
        if result.get("isError"):
            return ToolResult(ok=False, content=text or "MCP 工具报错",
                              error=ToolError(code="execution", message=text))
        return ToolResult(ok=True, content=text)
