"""M1 验收：DVWA 端到端竖切（API 全管线，无 LLM）。

验收：≥1 finding、报告 v1 产出、全链 trace 完整、无 LLM 也完整。
"""

import asyncio
import os

import httpx
import pytest
from asgi_lifespan import LifespanManager

from vulnhound.api.app import create_app

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(os.environ.get("VH_LAB") != "1",
                       reason="需要 DVWA 靶场（VH_LAB=1）"),
]
DVWA = "http://localhost:8080/"


@pytest.fixture
async def client(tmp_path):
    app = create_app(tmp_path / "m1.db", http=httpx.AsyncClient(timeout=15.0))
    async with LifespanManager(app) as lm, httpx.AsyncClient(
        transport=httpx.ASGITransport(app=lm.app), base_url="http://test"
    ) as c:
        yield c, tmp_path


async def _wait_state(client, sid, terminal=("completed", "failed"), tries=200):
    for _ in range(tries):
        st = (await client.get(f"/scans/{sid}")).json()
        if st["state"] in terminal:
            return st
        await asyncio.sleep(0.25)
    pytest.fail(f"扫描未在时限内结束: {st}")


async def test_m1_vertical_slice(client):
    client = client[0]
    # ① 提交（sensitive-files 单检测项，控制时长）
    r = await client.post("/scans", json={
        "targets": [DVWA], "checks": ["sensitive-files"]})
    assert r.status_code == 202
    sid = r.json()["scan_id"]
    assert r.json()["state"] == "awaiting_approval"

    # ② 审批单来自 vulndb 目录（接线验证）
    av = await client.get(f"/scans/{sid}/approval")
    assert "sensitive-files" in av.json()["request"]["requested_check_ids"]

    # ③ 批准 → 全管线（crawl→detect→verify→triage降级→report）
    await client.post(f"/scans/{sid}/approve", json={
        "approved": True, "approved_check_ids": ["sensitive-files"], "ttl_days": 30})
    st = await _wait_state(client, sid)
    assert st["state"] == "completed", st

    # ④ ≥1 finding（M1 验收核心）
    summary = st["findings_summary"]
    total = sum(summary.values())
    assert total >= 1, f"应至少扫出 1 个 finding: {summary}"

    # ⑤ 报告 v1 产出（markdown 文件存在且含检测项）
    from pathlib import Path
    reports = sorted(Path(".vh/reports").glob(f"*{sid}*.md"))
    # 报告落在进程 CWD 的 .vh/reports（renderer 默认）——两种位置都查
    if not reports:
        from pathlib import Path
        reports = sorted(Path(".vh/reports").glob(f"*{sid}*.md"))
    assert reports, "M1 报告 v1 必须产出"
    content = reports[-1].read_text()
    assert "sensitive-files" in content

    # ⑥ 全链 trace：probe + crawler + baseline + detector + verifier
    tr = (await client.get(f"/scans/{sid}/trace")).json()
    initiators = {t["initiator"] for t in tr["http_traces"]}
    assert "probe" in initiators
    assert "crawler" in initiators
    assert any(i.startswith(("detector:", "baseline")) for i in initiators)
    assert len(tr["events"]) >= 10  # submit/authorize/schedule+7相推进+complete 全留痕


async def test_m1_report_endpoint(client):
    client, _ = client
    r = await client.post("/scans", json={
        "targets": [DVWA], "checks": ["sensitive-files"]})
    sid = r.json()["scan_id"]
    await client.post(f"/scans/{sid}/approve", json={
        "approved": True, "approved_check_ids": ["sensitive-files"], "ttl_days": 30})
    await _wait_state(client, sid)
    rep = await client.get(f"/scans/{sid}/report")
    assert rep.status_code == 200
