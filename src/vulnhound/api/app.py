"""FastAPI 应用工厂：REST 唯一入口（薄壳——组装与业务全在 service 层）。"""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException
from starlette.responses import Response
from starlette.types import Scope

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
from vulnhound.api.routes_tools import router as tools_router
from vulnhound.contracts.errors import VulnhoundError
from vulnhound.service.runtime import UNSET, LLMOption, open_runtime

# SPA 面板产物目录（make panel-build → frontend/dist，gitignored）。
# 按包定位而非 cwd：uvicorn 可从任意目录拉起。parents[3] = 仓库根。
_PANEL_DIST = Path(__file__).resolve().parents[3] / "frontend" / "dist"


class _SPAStaticFiles(StaticFiles):
    """SPA fallback：未命中静态文件的前端路由（如 /login）回退 index.html。

    API 优先级不受影响——Starlette 按注册序匹配路由，API 路由先于末位 mount。
    """

    async def get_response(self, path: str, scope: Scope) -> Response:
        try:
            return await super().get_response(path, scope)
        except HTTPException as exc:
            if exc.status_code != 404:
                raise
            return await super().get_response("index.html", scope)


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
    app.include_router(tools_router)
    app.include_router(sse_router)
    app.include_router(agent_events_router)
    # SPA 静态挂载（末位：API 路由先注册先匹配，mount 只兜剩余请求；
    # dist 不存在时跳过——纯 API 模式（CI 首跑 pytest/未构建面板）不受影响）
    if _PANEL_DIST.is_dir():
        app.mount("/", _SPAStaticFiles(directory=str(_PANEL_DIST), html=True),
                  name="panel")
    return app
