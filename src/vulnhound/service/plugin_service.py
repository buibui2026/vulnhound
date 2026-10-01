"""PluginService：skills/mcps 插件面用例（安装/挂载/卸载 + 注册持久化 + 重启恢复）。

持久化语义：MCP 注册落 plugin_registrations（进程重启后 stdio 子进程不存活，
restore 按注册表重挂）；skills 安装即拷入文件系统（天然持久），注册表只记
安装来源，索引/加载始终以文件系统为准（容忍用户手删目录的漂移）。
"""

import logging

from vulnhound.contracts.protocols import Store, Tool
from vulnhound.contracts.rows import PluginRegistration
from vulnhound.contracts.service_io import McpView
from vulnhound.contracts.skills import SkillMeta
from vulnhound.mcp.registry import McpRegistry
from vulnhound.skills.library import SkillLibrary
from vulnhound.tools.registry import ToolRegistry

logger = logging.getLogger(__name__)


class PluginService:
    """插件装配的用例层：api 路由只调这里，不感知 mcp/skills 内部。"""

    def __init__(self, store: Store, library: SkillLibrary,
                 mcp_registry: McpRegistry, tool_registry: ToolRegistry):
        self._store = store
        self._library = library
        self._mcp = mcp_registry
        self._tools = tool_registry

    # —— skills ——

    async def list_skills(self) -> list[SkillMeta]:
        return self._library.list_skills()

    async def install_from_zip(self, zip_bytes: bytes) -> SkillMeta:
        """ZIP 上传安装单个技能（api multipart 唯一入口）。

        非法 ZIP / 无 SKILL.md / frontmatter 缺必填均抛 PluginError（422），
        失败零残留；成功即拷入文件系统并登记安装来源。
        """
        meta = self._library.install_from_zip(zip_bytes)
        await self._store.save_plugin_registration(PluginRegistration(
            kind="skill", name=meta.name, spec={"source": "zip-upload"}))
        return meta

    async def uninstall_skill(self, name: str) -> None:
        self._library.uninstall(name)  # 未安装抛 PluginError（422）
        await self._store.remove_plugin_registration("skill", name)

    # —— mcps ——

    async def list_mcps(self) -> list[McpView]:
        regs = {r.name: r for r in await self._store.list_plugin_registrations("mcp")}
        return [
            McpView(
                name=s.name, command=s.command, status=s.status.value,
                tool_names=s.tool_names,
                trusted=regs[s.name].trusted if s.name in regs else True,
            )
            for s in self._mcp.servers()
        ]

    async def mount_mcp(self, name: str, command: list[str], *, trusted: bool) -> list[str]:
        """信任确认经 McpRegistry（未确认抛 PluginError → 422）；成功后工具并入池。"""
        tools = await self._mcp.register(name, command, trusted=trusted)
        await self._store.save_plugin_registration(PluginRegistration(
            kind="mcp", name=name, spec={"command": command}, trusted=trusted))
        for t in tools:
            self._tools.register(t)
        return [t.name for t in tools]

    async def unmount_mcp(self, name: str) -> None:
        for t in self._mcp.tools_of(name):
            self._tools.unregister(t.name)
        await self._mcp.remove(name)
        await self._store.remove_plugin_registration("mcp", name)

    # —— 生命周期 ——

    async def restore(self) -> None:
        """启动恢复：按注册表重挂 MCP 并入池；skills 文件态无需恢复。"""
        for reg in await self._store.list_plugin_registrations("mcp"):
            command = reg.spec.get("command", [])
            if not command:
                logger.warning("注册表中的 MCP %s 缺少 command，跳过重挂", reg.name)
                continue
            tools: list[Tool] = await self._mcp.register(
                reg.name, command, trusted=True)  # 已落注册 = 已信任
            for t in tools:
                self._tools.register(t)
