"""运行时组装（composition root）：api 只 import service，接线全部在这层。

持有 store/http/调度器/runner/services 的生命周期；start()=恢复，aclose()=关停。
M4：插件面装配——SkillLibrary / McpRegistry / ToolRegistry / PluginService，
RECON 相位的 MCP 辅助探测钩子（aux_probe）在此实现并注入 pipeline。
"""

import logging
from collections.abc import Awaitable, Callable
from pathlib import Path

import httpx

from vulnhound.auth.guard import AuthGuard
from vulnhound.contracts.authz import OutboundRequest
from vulnhound.contracts.tools import Permission, ToolCtx
from vulnhound.mcp.registry import McpRegistry
from vulnhound.orchestrator.pipeline import ScanPipelineExecutor
from vulnhound.orchestrator.runner import ScanRunner
from vulnhound.orchestrator.scheduler import TargetScheduler
from vulnhound.report import ReportGenerator
from vulnhound.service.auth_service import AuthService
from vulnhound.service.plugin_service import PluginService
from vulnhound.service.report_service import ReportService
from vulnhound.service.scan_service import ScanService
from vulnhound.skills.library import GLOBAL_DEFAULT as SKILLS_GLOBAL_DEFAULT
from vulnhound.skills.library import SkillLibrary
from vulnhound.skills.tool import LoadSkillTool
from vulnhound.store.store import SqliteStore
from vulnhound.tools.builtin import (
    GetFindingsTool,
    GetSitemapTool,
    HttpRequestTool,
    RunCheckTool,
    SubmitTriageTool,
)
from vulnhound.tools.registry import ToolRegistry
from vulnhound.vulndb import CheckRegistry

logger = logging.getLogger(__name__)

AuxProbe = Callable[[str, str], Awaitable[None]]
MCP_PROBE_TOOL = "http_probe"  # 探测类 MCP 工具的约定名（07-mcp.md）


class ScanRuntime:
    """一次进程生命周期的全部 D 线组件（app.state 只暴露 services）。"""

    def __init__(self, store: SqliteStore, keeper: AuthGuard,
                 http: httpx.AsyncClient, owns_http: bool, max_concurrency: int = 3,
                 reports_dir: str | Path = ".vh/reports",
                 skills_dir: str | Path | None = None):
        self.store = store
        self.http = http
        self._keeper = keeper
        self._owns_http = owns_http
        # vulndb 注册表：构造即全量校验（入口点可解析），失败即拒绝启动
        self.registry = CheckRegistry.load()
        self.report_generator = ReportGenerator(
            store, {c.id: c for c in self.registry.checks()}, reports_dir)
        # —— 插件面装配（M4）：skills / mcp / 工具池 ——
        self.skill_library = SkillLibrary(
            global_dir=Path(skills_dir).expanduser() if skills_dir else SKILLS_GLOBAL_DEFAULT)
        self.mcp_registry = McpRegistry()
        self.tool_registry = ToolRegistry(gate=keeper)
        for tool in (HttpRequestTool(keeper), RunCheckTool(), GetSitemapTool(),
                     GetFindingsTool(), SubmitTriageTool(), LoadSkillTool(self.skill_library)):
            self.tool_registry.register(tool)
        self.plugin_service = PluginService(
            store, self.skill_library, self.mcp_registry, self.tool_registry)
        executor = ScanPipelineExecutor(
            keeper, store, self.registry,
            report_hook=self._generate_report,
            aux_probe=self._mcp_aux_probe,
        )
        self.scheduler = TargetScheduler(store, executor, max_concurrency)
        self.runner = ScanRunner(
            store, keeper, self.scheduler,
            check_catalog=[c.id for c in self.registry.checks()])
        self.scan_service = ScanService(store, self.runner)
        self.auth_service = AuthService(store)
        self.report_service = ReportService(store, self.report_generator)

    async def _generate_report(self, scan_id: str) -> Path:
        return await self.report_generator.generate(scan_id, fmt="md")

    async def _mcp_aux_probe(self, scan_id: str, target: str) -> None:
        """RECON 相位的 MCP 辅助探测（探测类工具约定名 http_probe）。

        出口唯一：出站经 GateKeeper（initiator=mcp:<tool>，trace 可归因）；
        MCP 工具只消费基线摘要做辅助分析，自身不出站。
        """
        tool = self.tool_registry.get(MCP_PROBE_TOOL)
        if tool is None or tool.permission is not Permission.NETWORK:
            return
        baseline = await self._keeper.send(OutboundRequest(
            url=target, method="GET", initiator=f"mcp:{tool.name}", scan_id=scan_id))
        result = await self.tool_registry.run(MCP_PROBE_TOOL, {
            "url": target, "status": baseline.status,
            "server": baseline.headers.get("server", ""),
            "content_type": baseline.headers.get("content-type", ""),
        }, ToolCtx(scan_id=scan_id, initiator=f"mcp:{tool.name}"))
        if result.ok:
            logger.info("MCP 辅助探测结论: %s", result.content[:200])

    async def start(self) -> None:
        """启动恢复：遗留 running→paused，authorized/retesting 孤儿重新入队；
        MCP 注册表重挂（stdio 子进程不跨重启）。"""
        await self.scheduler.recover()
        await self.plugin_service.restore()

    async def aclose(self) -> None:
        await self.scheduler.shutdown()
        await self.mcp_registry.aclose()
        if self._owns_http:
            await self.http.aclose()
        await self.store.__aexit__(None, None, None)


async def open_runtime(
    db_path: str | Path = "~/.vulnhound/vulnhound.db",
    *,
    ci: bool = False,
    http: httpx.AsyncClient | None = None,
    max_concurrency: int = 3,
    skills_dir: str | Path | None = None,
) -> ScanRuntime:
    """组装并恢复（可注入 http client 供测试 MockTransport）。"""
    store = SqliteStore(Path(db_path).expanduser())
    await store.__aenter__()
    owns_http = http is None
    client = http or httpx.AsyncClient(timeout=30.0)
    keeper = AuthGuard(store, client, ci=ci)
    runtime = ScanRuntime(store, keeper, client, owns_http, max_concurrency,
                          skills_dir=skills_dir)
    await runtime.start()
    return runtime
