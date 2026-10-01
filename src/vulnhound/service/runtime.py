"""运行时组装（composition root）：api 只 import service，接线全部在这层。

持有 store/http/调度器/runner/services 的生命周期；start()=恢复，aclose()=关停。
"""

from pathlib import Path

import httpx

from vulnhound.auth.guard import AuthGuard
from vulnhound.orchestrator.executors import ProbeExecutor
from vulnhound.orchestrator.runner import ScanRunner
from vulnhound.orchestrator.scheduler import TargetScheduler
from vulnhound.service.auth_service import AuthService
from vulnhound.service.scan_service import ScanService
from vulnhound.store.store import SqliteStore


class ScanRuntime:
    """一次进程生命周期的全部 D 线组件（app.state 只暴露 services）。"""

    def __init__(self, store: SqliteStore, keeper: AuthGuard,
                 http: httpx.AsyncClient, owns_http: bool, max_concurrency: int = 3):
        self.store = store
        self.http = http
        self._owns_http = owns_http
        self.scheduler = TargetScheduler(
            store, ProbeExecutor(keeper), max_concurrency)
        self.runner = ScanRunner(store, keeper, self.scheduler)
        self.scan_service = ScanService(store, self.runner)
        self.auth_service = AuthService(store)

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
