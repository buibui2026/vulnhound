"""运行时组装（composition root）：api 只 import service，接线全部在这层。

持有 store/http/LLM/调度器/runner/services 的生命周期；start()=恢复，aclose()=关停。
M2 任务①（env 全量接线，M0 终审 Important-2 清账）：
VH_DB_PATH / VH_CI / VH_TARGET_RATE / VH_LLM_BASE_URL+KEY+MODEL（三变量齐才启用，
缺任一即降级）——显式参数永远优先于 env（测试可注入，不读开发者 shell）。
M3：登录凭据 VH_LAB_USER/VH_LAB_PASS 只进内存 LoginConfig，不落库。
M4：插件面装配——SkillLibrary / McpRegistry / ToolRegistry / PluginService，
RECON 相位的 MCP 辅助探测钩子（aux_probe）在此实现并注入 pipeline。
"""

import logging
import os
from collections.abc import Awaitable, Callable, Mapping
from pathlib import Path

import httpx

from vulnhound.auth.guard import AuthGuard
from vulnhound.contracts.authz import OutboundRequest
from vulnhound.engine.login import LoginConfig
from vulnhound.contracts.protocols import LLMClient
from vulnhound.contracts.tools import Permission, ToolCtx
from vulnhound.mcp.registry import McpRegistry
from vulnhound.orchestrator.agent_wiring import LLMEnv, open_llm_client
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


def _env_int(env: Mapping[str, str], key: str, default: int) -> int:
    raw = env.get(key, "").strip()
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError:
        return default


class _Unset:
    """llm 参数缺省标记（None 已被"强制降级"占用）。"""

    def __repr__(self) -> str:
        return "UNSET"


UNSET = _Unset()

logger = logging.getLogger(__name__)

AuxProbe = Callable[[str, str], Awaitable[None]]
MCP_PROBE_TOOL = "http_probe"  # 探测类 MCP 工具的约定名（07-mcp.md）

LLMOption = LLMClient | None | _Unset
"""open_runtime/create_app 的 llm 三态：UNSET=读 env / None=强制降级 / 实例=注入。"""


def _login_from_env() -> LoginConfig | None:
    """两个凭据 env 都在才启用登录态扫描；缺席 = 匿名（M1 行为不变）。"""
    user = os.environ.get("VH_LAB_USER")
    password = os.environ.get("VH_LAB_PASS")
    if user and password:
        return LoginConfig(username=user, password=password)
    return None


class ScanRuntime:
    """一次进程生命周期的全部 D 线组件（app.state 只暴露 services）。"""

    def __init__(self, store: SqliteStore, keeper: AuthGuard,
                 http: httpx.AsyncClient, owns_http: bool, max_concurrency: int = 3,
                 llm: LLMClient | None = None,
                 reports_dir: str | Path = ".vh/reports",
                 skills_dir: str | Path | None = None):
        self.store = store
        self.http = http
        self._keeper = keeper
        self._owns_http = owns_http
        self._llm = llm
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
            llm=llm,
            login=_login_from_env(),
            aux_probe=self._mcp_aux_probe,
        )
        self.scheduler = TargetScheduler(store, executor, max_concurrency)
        self.runner = ScanRunner(
            store, keeper, self.scheduler,
            check_catalog=[c.id for c in self.registry.checks()])
        self.scan_service = ScanService(store, self.runner)
        self.auth_service = AuthService(store)
        self.report_service = ReportService(store, self.report_generator)

    async def _generate_report(self, scan_id: str,
                               narratives: Mapping[str, str] | None = None) -> Path:
        return await self.report_generator.generate(
            scan_id, fmt="md", narratives=narratives)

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
        """启动恢复：遗留 running→paused，authorized/retesting 孤儿重新入队。"""
        await self.scheduler.recover()
        await self.plugin_service.restore()  # MCP 注册表重挂（stdio 不跨重启）

    async def aclose(self) -> None:
        await self.scheduler.shutdown()
        await self.mcp_registry.aclose()
        if self._owns_http:
            await self.http.aclose()
        closer = getattr(self._llm, "aclose", None)
        if closer is not None:
            await closer()
        await self.store.__aexit__(None, None, None)


async def open_runtime(
    db_path: str | Path | None = None,
    *,
    ci: bool | None = None,
    http: httpx.AsyncClient | None = None,
    max_concurrency: int = 3,
    skills_dir: str | Path | None = None,
    llm: LLMOption = UNSET,
    env: Mapping[str, str] | None = None,
) -> ScanRuntime:
    """组装并恢复。参数缺省时读 env（VH_DB_PATH/VH_CI/VH_TARGET_RATE/VH_LLM_*）；
    llm 缺省读 env，None 强制降级，实例直接注入（测试）。"""
    source = env if env is not None else os.environ
    path = Path(db_path or source.get("VH_DB_PATH", "").strip()
                or "~/.vulnhound/vulnhound.db").expanduser()
    ci_mode = source.get("VH_CI", "").strip() == "1" if ci is None else ci
    rate = _env_int(source, "VH_TARGET_RATE", 5)
    store = SqliteStore(path)
    await store.__aenter__()
    owns_http = http is None
    client = http or httpx.AsyncClient(timeout=30.0)
    if isinstance(llm, _Unset):
        cfg = LLMEnv.from_env(dict(source))
        llm_client: LLMClient | None = open_llm_client(cfg) if cfg else None
    else:
        llm_client = llm
    runtime = ScanRuntime(store, AuthGuard(store, client, ci=ci_mode,
                                           default_rate=rate), client,
                          owns_http, max_concurrency,
                          skills_dir=skills_dir, llm=llm_client)
    await runtime.start()
    return runtime
