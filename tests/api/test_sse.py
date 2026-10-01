"""SSE 流测试（spec §7 契约）：snapshot/update/done 序列、心跳、404。"""

import asyncio
import json

import httpx
import pytest
from asgi_lifespan import LifespanManager

from vulnhound.api import routes_sse
from vulnhound.api.app import create_app
from vulnhound.contracts.service_io import StartScanRequest


def _handler(request):
    return httpx.Response(200, text="<html>dvwa</html>")


@pytest.fixture
async def client(tmp_path):
    app = create_app(tmp_path / "t.db", http=httpx.AsyncClient(
        transport=httpx.MockTransport(_handler), timeout=10.0),
        skills_dir=tmp_path / "skills")
    async with LifespanManager(app) as lm:
        transport = httpx.ASGITransport(app=lm.app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as c:
            yield c


async def _await_terminal(client, scan_id: str) -> dict:
    for _ in range(100):
        snap = (await client.get(f"/scans/{scan_id}")).json()
        if snap["state"] in {"completed", "failed"}:
            return snap
        await asyncio.sleep(0.05)
    raise AssertionError(f"扫描未到终态: {snap}")


async def _create_scan(client) -> str:
    r = await client.post("/scans", json={"targets": ["http://t/"]})
    assert r.status_code == 202
    return r.json()["scan_id"]


async def _create_and_complete_scan(client) -> str:
    """建扫描并批准到终态（SSE 的 done 判定用）。"""
    sid = await _create_scan(client)
    ap = await client.post(f"/scans/{sid}/approve", json={
        "approved": True, "approved_check_ids": ["sensitive-files"], "ttl_days": 30})
    assert ap.status_code == 200
    snap = await _await_terminal(client, sid)
    assert snap["state"] == "completed", snap
    return sid


async def _collect_until_done(client, scan_id: str) -> list[str]:
    lines: list[str] = []
    seen_done = False
    async with client.stream("GET", f"/scans/{scan_id}/events") as resp:
        assert resp.headers["content-type"].startswith("text/event-stream")
        async for line in resp.aiter_lines():
            lines.append(line)
            if seen_done and line.startswith("data: "):
                break  # done 帧的 data 行也收下再停（帧完整性）
            if line.startswith("event: done"):
                seen_done = True
    return lines


def _data_of(lines: list[str], event: str) -> dict:
    idx = next(i for i, l in enumerate(lines) if l.startswith(f"event: {event}"))
    data_line = lines[idx + 1]
    assert data_line.startswith("data: ")
    return json.loads(data_line[len("data: "):])


async def test_sse_lifecycle(client):
    """终态扫描：首帧 snapshot → 立即 done，流关闭。"""
    sid = await _create_and_complete_scan(client)
    lines = await _collect_until_done(client, sid)
    assert any(l.startswith("event: snapshot") for l in lines)
    assert any(l.startswith("event: done") for l in lines)
    snapshot = _data_of(lines, "snapshot")
    assert snapshot["state"] == "completed"
    assert "phase" in snapshot and "findings_summary" in snapshot and "progress" in snapshot
    done = _data_of(lines, "done")
    assert done["state"] == "completed"


async def test_sse_update_and_done_while_streaming(client):
    """流开着时批准：snapshot → update（含 new_events 状态迁移增量）→ done。"""
    sid = await _create_scan(client)
    task = asyncio.create_task(_collect_until_done(client, sid))
    await asyncio.sleep(0.2)  # 让流先发 snapshot（awaiting_approval）
    ap = await client.post(f"/scans/{sid}/approve", json={
        "approved": True, "approved_check_ids": ["sensitive-files"], "ttl_days": 30})
    assert ap.status_code == 200
    lines = await asyncio.wait_for(task, timeout=30)
    assert any(l.startswith("event: snapshot") for l in lines)
    updates = [l for l in lines if l.startswith("event: update")]
    assert updates, "状态迁移必须产生 update 帧"
    update = _data_of(lines, "update")
    assert update["state"] in {"authorized", "running", "completed"}
    assert update["new_events"], "update 携带 scan_events 增量"
    assert update["new_events"][0]["to_state"] in {"authorized", "running", "completed"}
    done = _data_of(lines, "done")
    assert done["state"] == "completed"
    # done 之后流结束：它是最后一帧事件
    assert lines[-1] == "" or lines[-1].startswith("data: ")


async def test_sse_heartbeat_comment_lines(tmp_path, monkeypatch):
    """静默期发 ``: heartbeat`` 注释行（15s 间隔，缩短后直连生成器验证）。

    httpx.ASGITransport 会把响应体整体收完才返回（不透传无限流），故心跳
    不走 HTTP——直接消费 _event_stream 生成器。
    """
    monkeypatch.setattr(routes_sse, "_POLL_SECONDS", 0.05)
    monkeypatch.setattr(routes_sse, "_HEARTBEAT_SECONDS", 0.15)
    app = create_app(tmp_path / "hb.db", http=httpx.AsyncClient(
        transport=httpx.MockTransport(_handler), timeout=10.0),
        skills_dir=tmp_path / "skills")
    async with LifespanManager(app):
        ref = await app.state.scan_service.start_scan(
            StartScanRequest(targets=["http://t/"]))  # awaiting_approval：静默流
        frames: list[str] = []
        async for chunk in routes_sse._event_stream(
                app.state.runtime.store, app.state.scan_service, ref.scan_id):
            frames.append(chunk)
            if sum(1 for f in frames if f.startswith(": ")) >= 2:
                break
    assert any(f.startswith("event: snapshot") for f in frames)
    assert sum(1 for f in frames if f.startswith(": ")) >= 2  # 心跳注释行
    assert not any(f.startswith("event: done") for f in frames)  # 非终态不发 done


async def test_sse_404(client):
    resp = await client.get("/scans/nonexistent/events")
    assert resp.status_code == 404
    assert resp.json()["error"] == "ScanNotFound"
