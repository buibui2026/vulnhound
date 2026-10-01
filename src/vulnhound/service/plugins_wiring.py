"""插件面装配（插件系独占领地，M4）：skills / mcp / 工具池 → PluginsBundle。

aux_probe 是 RECON 相位的 MCP 辅助探测（探测类工具约定名 http_probe，
07-mcp.md）：出口唯一——出站经 GateKeeper（initiator=mcp:<tool>，trace 可
归因）；MCP 工具只消费基线摘要做辅助分析，自身不出站。"""

import logging
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from pathlib import Path

from vulnhound.contracts.authz import OutboundRequest
from vulnhound.contracts.protocols import GateKeeper, Store
from vulnhound.contracts.tools import Permission, ToolCtx
from vulnhound.mcp.registry import McpRegistry
from vulnhound.service.plugin_service import PluginService
from vulnhound.skills.library import GLOBAL_DEFAULT as SKILLS_GLOBAL_DEFAULT
from vulnhound.skills.library import SkillLibrary
from vulnhound.skills.tool import LoadSkillTool
from vulnhound.tools.builtin import (
    GetFindingsTool,
    GetSitemapTool,
    HttpRequestTool,
    RunCheckTool,
    SubmitTriageTool,
)
from vulnhound.tools.registry import ToolRegistry

logger = logging.getLogger(__name__)

MCP_PROBE_TOOL = "http_probe"  # 探测类 MCP 工具的约定名
AuxProbe = Callable[[str, str], Awaitable[None]]


@dataclass
class PluginsBundle:
    """插件面组件集（runtime 只组合生命周期，不感知内部构造）。"""

    skill_library: SkillLibrary
    mcp_registry: McpRegistry
    tool_registry: ToolRegistry
    plugin_service: PluginService
    keeper: GateKeeper

    async def aux_probe(self, scan_id: str, target: str) -> None:
        """RECON 相位辅助探测注入管线（aux_probe 接缝的实现侧）。"""
        tool = self.tool_registry.get(MCP_PROBE_TOOL)
        if tool is None or tool.permission is not Permission.NETWORK:
            return
        baseline = await self.keeper.send(OutboundRequest(
            url=target, method="GET", initiator=f"mcp:{tool.name}", scan_id=scan_id))
        result = await self.tool_registry.run(MCP_PROBE_TOOL, {
            "url": target, "status": baseline.status,
            "server": baseline.headers.get("server", ""),
            "content_type": baseline.headers.get("content-type", ""),
        }, ToolCtx(scan_id=scan_id, initiator=f"mcp:{tool.name}"))
        if result.ok:
            logger.info("MCP 辅助探测结论: %s", result.content[:200])


def assemble_plugins(store: Store, keeper: GateKeeper,
                     skills_dir: str | Path | None) -> PluginsBundle:
    """skills / mcp / 工具池 / plugin_service 一站装配（原 runtime 构造段搬移）。"""
    skill_library = SkillLibrary(
        global_dir=Path(skills_dir).expanduser() if skills_dir else SKILLS_GLOBAL_DEFAULT)
    mcp_registry = McpRegistry()
    tool_registry = ToolRegistry(gate=keeper)
    for tool in (HttpRequestTool(keeper), RunCheckTool(), GetSitemapTool(),
                 GetFindingsTool(), SubmitTriageTool(), LoadSkillTool(skill_library)):
        tool_registry.register(tool)
    plugin_service = PluginService(store, skill_library, mcp_registry, tool_registry)
    return PluginsBundle(skill_library=skill_library, mcp_registry=mcp_registry,
                         tool_registry=tool_registry, plugin_service=plugin_service,
                         keeper=keeper)
