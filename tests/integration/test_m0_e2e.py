"""M0 端到端验收（真 DVWA）：审批触发 → 批准发包 → trace 留痕。

运行条件：VH_LAB=1 且 DVWA 已起（make lab-up）。
"""

import httpx
import pytest
from asgi_lifespan import LifespanManager

from vulnhound.api.app import create_app

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(__import__("os").environ.get("VH_LAB") != "1",
                       reason="需要 DVWA 靶场（VH_LAB=1）"),
]
DVWA = "http://localhost:8080/"


@pytest.fixture
async def client(tmp_path):
    app = create_app(tmp_path / "e2e.db", http=httpx.AsyncClient(timeout=15.0))
    async with LifespanManager(app) as lm, httpx.AsyncClient(
        transport=httpx.ASGITransport(app=lm.app), base_url="http://test"
    ) as c:
        yield c


async def test_m0_acceptance_flow(client):
    # ① 首扫触发审批
    r = await client.post("/scans", json={"targets": [DVWA]})
    assert r.status_code == 202
    sid = r.json()["scan_id"]
    assert r.json()["state"] == "awaiting_approval"

    # ② 审批单可取（human-in-loop）
    av = await client.get(f"/scans/{sid}/approval")
    assert av.status_code == 200
    assert av.json()["request"]["target"] == DVWA

    # ③ 批准 → probe 发包 → completed
    ap = await client.post(f"/scans/{sid}/approve", json={
        "approved": True, "approved_check_ids": ["sensitive-files"], "ttl_days": 30})
    assert ap.status_code == 200
    for _ in range(40):
        st = (await client.get(f"/scans/{sid}")).json()
        if st["state"] in {"completed", "failed"}:
            break
        await __import__("asyncio").sleep(0.25)
    assert st["state"] == "completed", st

    # ④ http_trace 有记录（先落库再发包，initiator=probe）
    tr = await client.get(f"/scans/{sid}/trace")
    assert tr.status_code == 200
    traces = tr.json()["http_traces"]
    assert traces, "probe 必须留痕"
    assert traces[0]["initiator"] == "probe"
    assert traces[0]["status"] in (200, 302)  # DVWA 根路径可能 302 → login.php
    assert traces[0]["latency_ms"] is not None


async def test_m0_ci_unauthorized_rejected_zero_trace(client):
    r = await client.post("/scans", json={
        "targets": ["http://localhost:9999/"], "ci": True})
    assert r.status_code == 202 and r.json()["state"] == "rejected"
    tr = await client.get(f"/scans/{r.json()['scan_id']}/trace")
    assert tr.json()["http_traces"] == []  # 零发包零留痕
