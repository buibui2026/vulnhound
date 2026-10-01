"""运行时组装（composition root）：api 只 import service，接线全部在这层。

持有 store/http/调度器/runner/services 的生命周期；start()=恢复，aclose()=关停。
登录凭据只经 env（VH_LAB_USER/VH_LAB_PASS）——只进内存 LoginConfig，不落库。
"""

import os
from pathlib import Path

import httpx

from vulnhound.auth.guard import AuthGuard
from vulnhound.engine.login import LoginConfig
from vulnhound.orchestrator.pipeline import ScanPipelineExecutor
from vulnhound.orchestrator.runner import ScanRunner
from vulnhound.orchestrator.scheduler import TargetScheduler
from vulnhound.report import ReportGenerator
from vulnhound.service.auth_service import AuthService
from vulnhound.service.report_service import ReportService
from vulnhound.service.scan_service import ScanService
from vulnhound.store.store import SqliteStore
from vulnhound.vulndb import CheckRegistry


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
                 reports_dir: str | Path = ".vh/reports"):
        self.store = store
        self.http = http
        self._owns_http = owns_http
        # vulndb 注册表：构造即全量校验（入口点可解析），失败即拒绝启动
        self.registry = CheckRegistry.load()
        self.report_generator = ReportGenerator(
            store, {c.id: c for c in self.registry.checks()}, reports_dir)
        executor = ScanPipelineExecutor(
            keeper, store, self.registry,
            report_hook=self._generate_report, login=_login_from_env(),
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

    async def start(self) -> None:
        """启动恢复：遗留 running→paused，authorized/retesting 孤儿重新入队。"""
        await self.scheduler.recover()

    async def aclose(self) -> None:
        await self.scheduler.shutdown()
        if self._owns_http:
            await self.http.aclose()
        await self.store.__aexit__(None, None, None)


async def open_runtime(
    db_path: str | Path = "~/.vulnhound/vulnhound.db",
    *,
    ci: bool = False,
    http: httpx.AsyncClient | None = None,
    max_concurrency: int = 3,
) -> ScanRuntime:
    """组装并恢复（可注入 http client 供测试 MockTransport）。"""
    store = SqliteStore(Path(db_path).expanduser())
    await store.__aenter__()
    owns_http = http is None
    client = http or httpx.AsyncClient(timeout=30.0)
    runtime = ScanRuntime(store, AuthGuard(store, client, ci=ci), client,
                          owns_http, max_concurrency)
    await runtime.start()
    return runtime
