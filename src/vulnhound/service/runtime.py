"""运行时组装（composition root）：api 只 import service，接线全部在这层。

三系装配独占 wiring 文件（llm_/login_/plugins_wiring），本文件只做组合顺序与
生命周期；env 缺省集 VH_DB_PATH/VH_CI/VH_TARGET_RATE/VH_LLM_*（M2/M3/M4 语义不变）。"""

import os
from collections.abc import Mapping
from pathlib import Path

import httpx

from vulnhound.auth.guard import AuthGuard
from vulnhound.contracts.protocols import LLMClient
from vulnhound.engine.crawler import CrawlConfig
from vulnhound.orchestrator.pipeline import ScanPipelineExecutor
from vulnhound.orchestrator.runner import ScanRunner
from vulnhound.orchestrator.scheduler import TargetScheduler
from vulnhound.report import ReportGenerator
from vulnhound.service.auth_service import AuthService
from vulnhound.service.llm_wiring import UNSET, LLMOption, _env_int, resolve_llm
from vulnhound.service.login_wiring import crawl_config_with_logout_guard, login_from_env
from vulnhound.service.plugins_wiring import assemble_plugins
from vulnhound.service.report_service import ReportService
from vulnhound.service.scan_service import ScanService
from vulnhound.store.store import SqliteStore
from vulnhound.vulndb import CheckRegistry


class ScanRuntime:
    """一次进程生命周期的全部 D 线组件（app.state 只暴露 services）。"""

    def __init__(self, store: SqliteStore, keeper: AuthGuard, http: httpx.AsyncClient,
                 owns_http: bool, max_concurrency: int = 3, llm: LLMClient | None = None,
                 reports_dir: str | Path = ".vh/reports", skills_dir: str | Path | None = None):
        self.store = store
        self.http = http
        self._owns_http, self._llm = owns_http, llm
        self.registry = CheckRegistry.load()  # 构造即全量校验，失败即拒绝启动
        catalog = {c.id: c for c in self.registry.checks()}
        self.report_generator = ReportGenerator(store, catalog, reports_dir)
        bundle = assemble_plugins(store, keeper, skills_dir)  # 插件面（M4）
        self.skill_library, self.mcp_registry = bundle.skill_library, bundle.mcp_registry
        self.tool_registry, self.plugin_service = bundle.tool_registry, bundle.plugin_service
        login = login_from_env()  # 会话系（M3）：凭据只进内存
        executor = ScanPipelineExecutor(
            keeper, store, self.registry, report_hook=self._generate_report,
            crawl_config=crawl_config_with_logout_guard(CrawlConfig(), login), llm=llm,
            login=login, aux_probe=bundle.aux_probe)
        self.scheduler = TargetScheduler(store, executor, max_concurrency)
        self.runner = ScanRunner(store, keeper, self.scheduler, check_catalog=list(catalog))
        self.scan_service = ScanService(store, self.runner)
        self.auth_service = AuthService(store)
        self.report_service = ReportService(store, self.report_generator)

    async def _generate_report(self, scan_id: str, narratives: Mapping[str, str] | None = None) -> Path:
        return await self.report_generator.generate(scan_id, fmt="md", narratives=narratives)

    async def start(self) -> None:
        # 启动恢复：遗留 running→paused，authorized/retesting 孤儿重新入队
        await self.scheduler.recover()
        await self.plugin_service.restore()  # MCP 注册表重挂（stdio 不跨重启）

    async def aclose(self) -> None:
        await self.scheduler.shutdown()
        await self.mcp_registry.aclose()
        if self._owns_http:
            await self.http.aclose()
        if (closer := getattr(self._llm, "aclose", None)) is not None:
            await closer()
        await self.store.__aexit__(None, None, None)


async def open_runtime(db_path: str | Path | None = None, *, ci: bool | None = None,
                       http: httpx.AsyncClient | None = None, max_concurrency: int = 3,
                       skills_dir: str | Path | None = None, llm: LLMOption = UNSET,
                       env: Mapping[str, str] | None = None) -> ScanRuntime:
    source = env if env is not None else os.environ
    path = Path(db_path or source.get("VH_DB_PATH", "").strip()
                or "~/.vulnhound/vulnhound.db").expanduser()
    ci_mode = source.get("VH_CI", "").strip() == "1" if ci is None else ci
    rate = _env_int(source, "VH_TARGET_RATE", 5)
    store = SqliteStore(path)
    await store.__aenter__()
    owns_http, client = http is None, (http or httpx.AsyncClient(timeout=30.0))
    runtime = ScanRuntime(store, AuthGuard(store, client, ci=ci_mode, default_rate=rate),
                          client, owns_http, max_concurrency, skills_dir=skills_dir,
                          llm=resolve_llm(llm, source))
    await runtime.start()
    return runtime
