"""SSE 路由：GET /scans/{id}/events —— 扫描进度实时推送（spec §4 #4 / §7 契约）。

事件序列：snapshot（首帧全量）→ update（快照字段 + new_events 状态迁移增量）
→ done（终态后关流）；静默超 15s 发 ``: heartbeat`` 注释行防中间件断连。
实现 = 1s 轮 store 推增量（与前端轮询同源，不引入新不变量）；scan 不存在 → 404。
"""

import asyncio
import json
import time
from collections.abc import AsyncIterator

from fastapi import APIRouter, Request
from fastapi.responses import StreamingResponse

from vulnhound.contracts.protocols import Store
from vulnhound.contracts.state import ScanState

router = APIRouter(prefix="/scans", tags=["scans"])

_POLL_SECONDS = 1.0
_HEARTBEAT_SECONDS = 15.0
_TERMINAL_STATES = frozenset(
    s.value for s in (ScanState.REJECTED, ScanState.FAILED,
                      ScanState.CANCELLED, ScanState.COMPLETED)
)


def _sse(event: str, payload: dict) -> str:
    return f"event: {event}\ndata: {json.dumps(payload, ensure_ascii=False)}\n\n"


@router.get("/{scan_id}/events")
async def stream_scan_events(scan_id: str, request: Request) -> StreamingResponse:
    store: Store = request.app.state.runtime.store
    await store.get_scan(scan_id)  # 不存在 → ScanNotFound → 404（流开始前）
    scan_service = request.app.state.scan_service  # _snapshot 组装复用 GET /scans/{id}
    return StreamingResponse(
        _event_stream(store, scan_service, scan_id),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


async def _event_stream(store: Store, scan_service, scan_id: str) -> AsyncIterator[str]:
    """轮询生成器：snapshot → update* → done；静默期心跳（scan_service=ScanService）。"""
    # snapshot 前已存在的 scan_events 不算增量：基线 = 当前 timeline 长度
    sent_events = len((await store.get_trace_timeline(scan_id)).events)
    last_beat = time.monotonic()
    snapshot = (await scan_service.get_scan(scan_id)).model_dump(mode="json")
    yield _sse("snapshot", snapshot)
    if snapshot["state"] in _TERMINAL_STATES:
        yield _sse("done", {"state": snapshot["state"]})
        return
    while True:
        await asyncio.sleep(_POLL_SECONDS)
        timeline = await store.get_trace_timeline(scan_id)
        new_events = [e.model_dump(mode="json") for e in timeline.events[sent_events:]]
        sent_events = len(timeline.events)
        current = (await scan_service.get_scan(scan_id)).model_dump(mode="json")
        if new_events or current != snapshot:
            snapshot = current
            yield _sse("update", {**snapshot, "new_events": new_events})
            last_beat = time.monotonic()
        if current["state"] in _TERMINAL_STATES:
            yield _sse("done", {"state": current["state"]})
            return
        if time.monotonic() - last_beat >= _HEARTBEAT_SECONDS:
            yield ": heartbeat\n\n"  # SSE 注释行：保活，不产生客户端事件
            last_beat = time.monotonic()
