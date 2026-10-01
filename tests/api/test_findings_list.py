"""GET /scans/{id}/findings：详情页 findings 表格数据端点（F 线缺口补齐）。"""

import httpx
import pytest
from asgi_lifespan import LifespanManager

from vulnhound.api.app import create_app
from vulnhound.contracts.results import Finding


def _handler(request):
    return httpx.Response(200, text="<html>dvwa</html>")


@pytest.fixture
async def app(tmp_path):
    """yield FastAPI 实例（state.runtime.store 供直写种子）；ASGI 调用走 lm.app。"""
    application = create_app(tmp_path / "t.db", http=httpx.AsyncClient(
        transport=httpx.MockTransport(_handler), timeout=10.0),
        skills_dir=tmp_path / "skills")
    async with LifespanManager(application) as lm:
        yield application, lm.app


async def test_findings_list_roundtrip(app):
    """种子 finding 直写 store → 端点回读：面板表格所需的字段全部就位。"""
    application, asgi = app
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=asgi),
                                 base_url="http://test") as client:
        sid = (await client.post("/scans", json={"targets": ["http://t/"]})).json()["scan_id"]
        await application.state.runtime.store.upsert_finding(Finding(
            id="f-1", scan_id=sid, check_id="sensitive-files", entry_id="GET /",
            severity="high", cwe="CWE-538", status="confirmed",
            triage_reason="备份文件可公开访问"))
        r = await client.get(f"/scans/{sid}/findings")
        assert r.status_code == 200
        rows = r.json()
        assert [f["id"] for f in rows] == ["f-1"]
        assert rows[0]["check_id"] == "sensitive-files"
        assert rows[0]["severity"] == "high"
        assert rows[0]["status"] == "confirmed"
        assert rows[0]["scan_id"] == sid


async def test_findings_list_empty(app):
    """无 findings 的 scan → 空列表（非 404）：面板空态文案靠它区分。"""
    _, asgi = app
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=asgi),
                                 base_url="http://test") as client:
        sid = (await client.post("/scans", json={"targets": ["http://t/"]})).json()["scan_id"]
        r = await client.get(f"/scans/{sid}/findings")
        assert r.status_code == 200 and r.json() == []


async def test_findings_list_404(app):
    _, asgi = app
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=asgi),
                                 base_url="http://test") as client:
        r = await client.get("/scans/nope/findings")
        assert r.status_code == 404 and r.json()["error"] == "ScanNotFound"
