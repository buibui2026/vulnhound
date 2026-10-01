"""FastAPI 应用工厂：REST 唯一入口（薄壳——组装与业务全在 service 层）。"""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from vulnhound.api import errors
from vulnhound.api.routes_agent_events import router as agent_events_router
from vulnhound.api.routes_auth import install_panel_auth
from vulnhound.api.routes_auth import router as auth_router
from vulnhound.api.routes_authz import router as authz_router
from vulnhound.api.routes_checks import router as checks_router
from vulnhound.api.routes_findings import router as findings_router
from vulnhound.api.routes_plugins import router as plugins_router
from vulnhound.api.routes_runtime import router as runtime_router
from vulnhound.api.routes_scans import router as scans_router
from vulnhound.api.routes_sse import router as sse_router
from vulnhound.api.routes_targets import router as targets_router
from vulnhound.contracts.errors import VulnhoundError
from vulnhound.service.runtime import UNSET, LLMOption, open_runtime


def create_app(
    db_path: str | Path | None = None,
    *,
    ci: bool | None = None,
    http: httpx.AsyncClient | None = None,
    skills_dir: str | Path | None = None,
    llm: LLMOption = UNSET,
) -> FastAPI:
    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        runtime = await open_runtime(db_path, ci=ci, http=http,
                                     skills_dir=skills_dir, llm=llm)
        app.state.runtime = runtime
        app.state.scan_service = runtime.scan_service
        app.state.auth_service = runtime.auth_service
        app.state.plugin_service = runtime.plugin_service
        try:
            yield
        finally:
            await runtime.aclose()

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
    app.include_router(plugins_router)
    # —— M6 面板支撑端点（spec §4 #1-#8）——
    install_panel_auth(app)  # 未配 VH_PANEL_USER/PASS 时中间件直通
    app.include_router(auth_router)
    app.include_router(targets_router)
    app.include_router(checks_router)
    app.include_router(runtime_router)
    app.include_router(sse_router)
    app.include_router(agent_events_router)
    return app
