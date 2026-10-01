"""工具管理路由：列出全部工具（内置+MCP）+ 启停控制。

Agent 只看到已启用的工具——这就是用户要的"可控"：
在 MCP 页面统一管理所有工具，不管来源是内置还是外部 MCP server。
"""

from fastapi import APIRouter, Request
from pydantic import BaseModel

router = APIRouter(prefix="/tools", tags=["tools"])

# 运行时工具启停状态（内存；重启恢复全开）
_disabled: set[str] = set()


class ToolView(BaseModel):
    name: str
    description: str
    permission: str  # safe / network / destructive
    source: str      # builtin / mcp
    enabled: bool


class ToggleInput(BaseModel):
    enabled: bool


@router.get("", response_model=list[ToolView])
async def list_tools(request: Request) -> list[ToolView]:
    """列出全部已注册工具（内置 + MCP），含启停状态。"""
    runtime = request.app.state.runtime
    registry = getattr(runtime, "tool_registry", None)
    if registry is None:
        return []
    views = []
    for name in registry.names():
        tool = registry.get(name)
        if tool is None:
            continue
        source = "mcp" if hasattr(tool, "_mcp_server") else "builtin"
        views.append(ToolView(
            name=name,
            description=tool.description,
            permission=tool.permission.value if hasattr(tool.permission, "value") else str(tool.permission),
            source=source,
            enabled=name not in _disabled,
        ))
    return views


@router.put("/{name}/toggle", status_code=200)
async def toggle_tool(name: str, body: ToggleInput,
                      request: Request) -> dict[str, str]:
    """启用/禁用工具。禁用的工具从 Agent 工具池中隐藏。"""
    if body.enabled:
        _disabled.discard(name)
    else:
        _disabled.add(name)
    return {"status": "ok", "tool": name, "enabled": str(body.enabled)}


def is_tool_enabled(name: str) -> bool:
    """ToolRegistry.schemas 的过滤器——禁用的工具不进 Agent 白名单。"""
    return name not in _disabled
