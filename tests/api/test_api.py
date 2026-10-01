"""API 契约测试：审批回路 / 预授权直通 / 错误映射（httpx ASGITransport + lifespan）。"""

import asyncio

import httpx
import pytest
from asgi_lifespan import LifespanManager

from vulnhound.api.app import create_app


def _handler(request):
    return httpx.Response(200, text="<html>dvwa</html>")


async def _await_state(client, scan_id: str, states: set[str]) -> dict:
    """轮询直到 scan 进入目标状态集（长任务 202+轮询约定）。"""
    snap = {}
    for _ in range(50):
        snap = (await client.get(f"/scans/{scan_id}")).json()
        if snap.get("state") in states:
            break
        await asyncio.sleep(0.02)
    return snap


@pytest.fixture
async def client(tmp_path):
    app = create_app(tmp_path / "t.db", http=httpx.AsyncClient(
        transport=httpx.MockTransport(_handler), timeout=10.0))
    async with LifespanManager(app) as lm:
        transport = httpx.ASGITransport(app=lm.app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as c:
            yield c


async def test_m0_flow_via_api(client):
    r = await client.post("/scans", json={"targets": ["http://t/"]})
    assert r.status_code == 202
    sid = r.json()["scan_id"]
    assert r.json()["state"] == "awaiting_approval"

    av = await client.get(f"/scans/{sid}/approval")
    assert av.status_code == 200 and av.json()["request"]["target"] == "http://t/"

    ap = await client.post(f"/scans/{sid}/approve", json={
        "approved": True, "approved_check_ids": ["sensitive-files"], "ttl_days": 30})
    assert ap.status_code == 200
    assert ap.json()["state"] in {"authorized", "running", "completed"}

    for _ in range(50):
        st = (await client.get(f"/scans/{sid}")).json()
        if st["state"] == "completed":
            break
        await asyncio.sleep(0.02)
    assert st["state"] == "completed"

    tr = await client.get(f"/scans/{sid}/trace")
    assert tr.status_code == 200
    assert len(tr.json()["http_traces"]) >= 1  # M0 验收③的前身
    assert tr.json()["http_traces"][0]["initiator"] == "probe"


async def test_reject_path(client):
    r = await client.post("/scans", json={"targets": ["http://t/"]})
    sid = r.json()["scan_id"]
    ap = await client.post(f"/scans/{sid}/approve", json={
        "approved": False, "approved_check_ids": []})
    assert ap.status_code == 200 and ap.json()["state"] == "rejected"


async def test_ci_mode_rejected(client):
    r = await client.post("/scans", json={"targets": ["http://t/"], "ci": True})
    assert r.status_code == 202 and r.json()["state"] == "rejected"


async def test_preauthorized_direct_complete(client):
    await client.post("/authorizations", json={
        "target_pattern": "http://t/*", "allowed_check_ids": "all",
        "expires_at": "2099-01-01T00:00:00", "approved_by": "api:test"})
    r = await client.post("/scans", json={"targets": ["http://t/"]})
    assert r.status_code == 202 and r.json()["state"] == "authorized"  # 后台执行
    sid = r.json()["scan_id"]
    st = await _await_state(client, sid, {"completed", "failed"})
    assert st["state"] == "completed", st


async def test_list_scans(client):
    await client.post("/scans", json={"targets": ["http://t/"]})
    r = await client.get("/scans")
    assert r.status_code == 200 and len(r.json()) >= 1


async def test_404_mapping(client):
    r = await client.get("/scans/nope")
    assert r.status_code == 404 and r.json()["error"] == "ScanNotFound"


async def test_409_mapping(client):
    r = await client.post("/scans", json={"targets": ["http://t/"]})
    sid = r.json()["scan_id"]
    first = await client.post(f"/scans/{sid}/approve", json={
        "approved": True, "approved_check_ids": ["sensitive-files"]})
    assert first.status_code == 200
    again = await client.post(f"/scans/{sid}/approve", json={   # completed 再 approve
        "approved": True, "approved_check_ids": ["sensitive-files"]})
    assert again.status_code == 409 and again.json()["error"] == "IllegalTransition"


async def test_authorization_crud(client):
    r = await client.post("/authorizations", json={
        "target_pattern": "http://x/*", "allowed_check_ids": ["sensitive-files"],
        "expires_at": "2099-01-01T00:00:00", "approved_by": "api:test"})
    assert r.status_code == 201
    lst = await client.get("/authorizations")
    assert any(a["target_pattern"] == "http://x/*" for a in lst.json())
    d = await client.request("DELETE", "/authorizations/http://x/*")
    assert d.status_code == 200
    lst2 = await client.get("/authorizations")
    assert not any(a["target_pattern"] == "http://x/*" for a in lst2.json())


# —— D 线新增：控制操作端点 / 取证链端点 / 错误映射补全 ——


async def _complete_scan(client, target="http://t/"):
    await client.post("/authorizations", json={
        "target_pattern": target + "*", "allowed_check_ids": "all",
        "expires_at": "2099-01-01T00:00:00", "approved_by": "api:test"})
    r = await client.post("/scans", json={"targets": [target]})
    sid = r.json()["scan_id"]
    st = await _await_state(client, sid, {"completed", "failed"})
    assert st["state"] == "completed", st
    return sid


async def test_lifecycle_endpoints_mapped(client):
    sid = await _complete_scan(client)
    # completed 上 pause/retry/cancel → 409 IllegalTransition
    for op in ("pause", "retry", "cancel"):
        r = await client.post(f"/scans/{sid}/{op}")
        assert r.status_code == 409, (op, r.status_code)
        assert r.json()["error"] == "IllegalTransition"
    # completed 上 retest → 202/ScanRef（retesting 入队）
    rt = await client.post(f"/scans/{sid}/retest")
    assert rt.status_code == 202
    assert rt.json()["state"] in {"retesting", "running", "completed"}


async def test_pause_resume_roundtrip(client):
    sid = await _complete_scan(client)
    # completed 不可 pause；构造 running 不便经 API——retest 进行中也不可 pause（矩阵）
    r = await client.post(f"/scans/{sid}/pause")
    assert r.status_code == 409
    # resume 对非 paused 也 409
    r2 = await client.post(f"/scans/{sid}/resume")
    assert r2.status_code == 409


async def test_finding_chain_endpoint(client):
    sid = await _complete_scan(client)
    tr = await client.get(f"/scans/{sid}/trace")
    assert tr.status_code == 200
    # 无 finding 时 404
    r = await client.get("/findings/nope/trace")
    assert r.status_code == 404 and r.json()["error"] == "ScanNotFound"


async def test_snapshot_has_progress_fields(client):
    sid = await _complete_scan(client)
    snap = (await client.get(f"/scans/{sid}")).json()
    assert snap["findings_summary"] == {}
    assert snap["progress"]["requests_sent"] >= 1  # probe 留痕
    assert snap["progress"]["phases_done"] >= 1
