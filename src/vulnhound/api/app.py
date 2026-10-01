"""FastAPI 应用工厂：REST 唯一入口（M0 子集路由）。"""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from vulnhound.api import errors
from vulnhound.api.routes_authz import router as authz_router
from vulnhound.api.routes_findings import router as findings_router
from vulnhound.api.routes_scans import router as scans_router
from vulnhound.auth.guard import AuthGuard
from vulnhound.contracts.errors import VulnhoundError
from vulnhound.orchestrator.executors import ProbeExecutor
from vulnhound.orchestrator.runner import ScanRunner
from vulnhound.orchestrator.scheduler import TargetScheduler
from vulnhound.service.auth_service import AuthService
from vulnhound.service.scan_service import ScanService
from vulnhound.store.store import SqliteStore


def create_app(
    db_path: str | Path = "~/.vulnhound/vulnhound.db",
    *,
    ci: bool = False,
    http: httpx.AsyncClient | None = None,
) -> FastAPI:
    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        store = SqliteStore(Path(db_path).expanduser())
        await store.__aenter__()
        owns_http = http is None
        client = http or httpx.AsyncClient(timeout=30.0)
        app.state.store = store
        app.state.http = client
        app.state.owns_http = owns_http
        app.state.keeper = AuthGuard(store, client, ci=ci)
        scheduler = TargetScheduler(store, ProbeExecutor(app.state.keeper))
        app.state.scheduler = scheduler
        app.state.runner = ScanRunner(store, app.state.keeper, scheduler)
        app.state.scan_service = ScanService(store, app.state.runner)
        app.state.auth_service = AuthService(store)
        await scheduler.recover()  # 上次进程遗留的 running → paused（人工 resume）
        try:
            yield
        finally:
            await scheduler.shutdown()
            if owns_http:
                await client.aclose()
            await store.__aexit__(None, None, None)

    app = FastAPI(title="vulnhound", version="0.1.0", lifespan=lifespan)

    @app.exception_handler(VulnhoundError)
    async def domain_error(_: Request, exc: VulnhoundError) -> JSONResponse:

        http_exc = errors.to_http(exc)
        return JSONResponse(
            status_code=http_exc.status_code,
            content={"detail": http_exc.detail, "error": type(exc).__name__},
        )

    app.include_router(scans_router)
    app.include_router(authz_router)
    app.include_router(findings_router)
    return app
