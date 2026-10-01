"""SPA 静态挂载/fallback（Task 9 ①）：dist 存在时前端路由回 index.html，API 仍 JSON。

dist（gitignored）本地由 make panel-build 产出；无 dist 的环境（CI 首跑 pytest）
由 fixture 脚手架最小 index.html 并在结束后清理——测试处处确定性，不依赖构建顺序。
"""

import httpx
import pytest
from asgi_lifespan import LifespanManager

from vulnhound.api import app as app_module
from vulnhound.api.app import create_app

_MARKER = "vh-spa-fixture"


@pytest.fixture
def dist():
    """确保 frontend/dist/index.html 存在且含标记：真构建产物备份后在结束时还原。

    dist 是 gitignored 的一次性构建产物——测试临时接管 index.html（真构建产物
    备份还原；缺失则脚手架后清理），使断言处处确定性、不依赖构建顺序。
    """
    d = app_module._PANEL_DIST
    created_dir = not d.is_dir()
    if created_dir:
        d.mkdir(parents=True)
    index = d / "index.html"
    backup = index.read_bytes() if index.exists() else None
    index.write_text(
        f"<!doctype html><html><body>{_MARKER}</body></html>", encoding="utf-8")
    yield d
    if backup is not None:
        index.write_bytes(backup)
    else:
        index.unlink()
    if created_dir:
        d.rmdir()


@pytest.fixture
async def client(dist, tmp_path):
    app = create_app(tmp_path / "spa.db")
    async with LifespanManager(app) as lm, httpx.AsyncClient(
        transport=httpx.ASGITransport(app=lm.app), base_url="http://test"
    ) as c:
        yield c


async def test_spa_route_falls_back_to_index_html(client):
    """GET /login（前端路由，无对应静态文件）→ index.html（SPA fallback）。"""
    r = await client.get("/login")
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/html")
    assert _MARKER in r.text


async def test_root_serves_index_html(client):
    root = await client.get("/")
    assert root.status_code == 200
    assert root.headers["content-type"].startswith("text/html")


async def test_api_routes_take_priority_over_mount(client):
    """API 路由先注册先匹配：GET /scans 返回 JSON 而非 index.html。"""
    r = await client.get("/scans")
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("application/json")
    assert isinstance(r.json(), list)

    spec = await client.get("/openapi.json")
    assert spec.status_code == 200 and "paths" in spec.json()


async def test_mount_skipped_when_dist_absent(monkeypatch, tmp_path):
    """dist 不存在（未构建）→ 跳过挂载：前端路由 404，API 照常。"""
    monkeypatch.setattr(app_module, "_PANEL_DIST", tmp_path / "absent")
    app = create_app(tmp_path / "t.db")
    async with LifespanManager(app) as lm, httpx.AsyncClient(
        transport=httpx.ASGITransport(app=lm.app), base_url="http://test"
    ) as client:
        r = await client.get("/login")
        assert r.status_code == 404  # 无 mount → 无 SPA fallback
        api = await client.get("/scans")
        assert api.status_code == 200
