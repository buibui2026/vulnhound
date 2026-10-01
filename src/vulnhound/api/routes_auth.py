"""面板登录路由 + 鉴权中间件安装（spec §4 #1）。

D4 决策：默认无鉴权仅本地；VH_PANEL_USER/PASS 双变量齐备才启用登录。
token 只存内存（单用户本地工具，无注册/角色——spec §10 非目标）。
"""

import os
import secrets
from collections.abc import Awaitable, Callable, Mapping

from fastapi import APIRouter, FastAPI, HTTPException, Request, Response
from pydantic import BaseModel

router = APIRouter(prefix="/auth", tags=["auth"])

_EXEMPT_PATHS = frozenset({"/auth/login", "/docs", "/redoc", "/openapi.json"})


class LoginRequest(BaseModel):
    """POST /auth/login 请求体。"""

    username: str
    password: str


class PanelAuth:
    """内存 token 服务：VH_PANEL_USER/PASS 双变量齐备才启用（未配=直进）。"""

    def __init__(self, env: Mapping[str, str] | None = None) -> None:
        source = env if env is not None else os.environ
        self._user = source.get("VH_PANEL_USER", "").strip()
        self._password = source.get("VH_PANEL_PASS", "").strip()
        self._tokens: set[str] = set()

    @property
    def enabled(self) -> bool:
        return bool(self._user and self._password)

    def issue(self, username: str, password: str) -> str | None:
        """校验通过签发新 token；任一不符返回 None（常量时间比较）。"""
        if not self.enabled:
            return None
        if not (_eq(username, self._user) and _eq(password, self._password)):
            return None
        token = secrets.token_urlsafe(32)
        self._tokens.add(token)
        return token

    def valid(self, token: str) -> bool:
        return token in self._tokens


def _eq(candidate: str, expected: str) -> bool:
    """常量时间比较（compare_digest 要求两端同为 ASCII str）。"""
    return secrets.compare_digest(
        candidate.encode("utf-8"), expected.encode("utf-8"))


def install_panel_auth(app: FastAPI) -> None:
    """app.py 追加式装配：挂 PanelAuth 到 state 并注册 HTTP 门卫中间件。

    未配 env 时中间件直通（零开销分支）；配置后除豁免路径外一律验
    ``Authorization: Bearer <token>``。
    """
    app.state.panel_auth = PanelAuth()

    @app.middleware("http")
    async def _panel_gate(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        auth: PanelAuth = request.app.state.panel_auth
        if not auth.enabled or request.url.path in _EXEMPT_PATHS:
            return await call_next(request)
        header = request.headers.get("Authorization", "")
        scheme, _, token = header.partition(" ")
        if scheme.lower() != "bearer" or not auth.valid(token.strip()):
            return Response(
                status_code=401,
                content='{"detail": "未登录或 token 失效"}',
                media_type="application/json",
            )
        return await call_next(request)


@router.post("/login")
async def login(req: LoginRequest, request: Request) -> dict[str, str]:
    """凭据校验 → 内存 token；未启用或凭据错误一律 401。"""
    auth: PanelAuth = request.app.state.panel_auth
    token = auth.issue(req.username, req.password)
    if token is None:
        raise HTTPException(status_code=401, detail="用户名或密码错误")
    return {"token": token}
