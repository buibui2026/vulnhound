"""新增 5 个面板支撑端点（spec §4 #1/2/3/5/6）。"""
import httpx
import pytest
from asgi_lifespan import LifespanManager

from vulnhound.api.app import create_app


@pytest.fixture
async def client(tmp_path):
    app = create_app(tmp_path / "t.db", http=httpx.AsyncClient(
        transport=httpx.MockTransport(lambda r: httpx.Response(200, text="<html>ok</html>",
            headers={"Server": "nginx/1.24"}))))
    async with (
        LifespanManager(app) as lm,
        httpx.AsyncClient(transport=httpx.ASGITransport(app=lm.app),
                          base_url="http://test") as c,
    ):
        yield c


async def test_login_no_credentials_skips(client):
    """未配 VH_PANEL_USER 时 auth 中间件跳过（本地直进）。"""
    r = await client.get("/scans")
    assert r.status_code == 200  # 不需要 token


async def test_login_with_env(tmp_path, monkeypatch):
    monkeypatch.setenv("VH_PANEL_USER", "admin")
    monkeypatch.setenv("VH_PANEL_PASS", "secret")
    app = create_app(tmp_path / "t2.db")
    async with (
        LifespanManager(app) as lm,
        httpx.AsyncClient(transport=httpx.ASGITransport(app=lm.app),
                          base_url="http://test") as c,
    ):
        bad = await c.post("/auth/login", json={"username": "admin", "password": "wrong"})
        assert bad.status_code == 401
        ok = await c.post("/auth/login", json={"username": "admin", "password": "secret"})
        assert ok.status_code == 200 and "token" in ok.json()


async def test_targets_probe(client):
    r = await client.post("/targets/probe", json={"url": "http://t/"})
    assert r.status_code == 200
    d = r.json()
    assert d["reachable"] is True and d["status"] == 200 and "nginx" in d["server"]


async def test_checks_catalog(client):
    r = await client.get("/checks")
    assert r.status_code == 200
    checks = r.json()
    assert len(checks) == 7
    assert any(c["id"] == "file-upload" and c["destructive"] for c in checks)


async def test_runtime_status(client):
    r = await client.get("/runtime/status")
    assert r.status_code == 200
    d = r.json()
    assert "llm" in d and "roles" in d
    assert any(role["name"] == "recon" for role in d["roles"])
