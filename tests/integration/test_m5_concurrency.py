"""M5 验收：多目标并发真机实测（3 本地 fixture 目标 + DVWA = 4 目标一次扇出）。

断言三件套：
① 一次 POST /scans 多目标扇出，4 个 scan 全部 completed；
② 隔离性——每 scan 的 http_trace 只打自己的 target（URL 前缀），
   findings 不串（各 fixture 目标恰 1 条 .git/HEAD 命中、DVWA ≥1），
   报告不含其他目标的 origin；
③ 并发性——scan 事件时间窗存在重叠（真并发而非排队），
   且总墙钟 < 2×最慢单目标时长（宽松上界）。
"""

import asyncio
import os
import threading
import time
from datetime import UTC, datetime, timedelta
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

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
CHECKS = ["sensitive-files"]


class _QuietHandler(SimpleHTTPRequestHandler):
    """静音访问日志（pytest 输出不被逐请求日志淹没）。"""

    def log_message(self, *_args: object) -> None:
        pass


class FixtureSite:
    """tmp 目录 + ThreadingHTTPServer = 一个独立本地目标。

    index.html 唯一内容且无外链（sitemap 恰 1 个 url 入口），
    .git/HEAD 内容命中 sensitive-files 指纹（恰 1 条 finding）。
    """

    def __init__(self, www: Path):
        self._server = ThreadingHTTPServer(
            ("127.0.0.1", 0), partial(_QuietHandler, directory=str(www)))
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    @property
    def url(self) -> str:
        host, port = self._server.server_address[:2]
        return f"http://{host}:{port}/"

    def start(self) -> None:
        self._thread.start()

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()


def _make_site(base: Path, name: str) -> FixtureSite:
    www = base / name
    (www / ".git").mkdir(parents=True)
    (www / "index.html").write_text(
        f"<html><body><h1>m5-fixture-{name}</h1></body></html>", encoding="utf-8")
    (www / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    site = FixtureSite(www)
    site.start()
    return site


@pytest.fixture
async def client(tmp_path):
    app = create_app(tmp_path / "m5c.db", http=httpx.AsyncClient(timeout=15.0),
                     skills_dir=tmp_path / "skills")
    async with LifespanManager(app) as lm, httpx.AsyncClient(
        transport=httpx.ASGITransport(app=lm.app), base_url="http://test"
    ) as c:
        yield c


@pytest.fixture
def sites(tmp_path):
    started = [_make_site(tmp_path, n) for n in ("alpha", "beta", "gamma")]
    yield started
    for s in started:
        s.close()


def _origin(url: str) -> str:
    scheme, _, rest = url.partition("://")
    return f"{scheme}://{rest.partition('/')[0]}"


async def _wait_terminal(client, scan_ids: list[str], tries: int = 280) -> dict[str, dict]:
    """轮询到全部终态；返回 scan_id → 最终快照。"""
    pending = set(scan_ids)
    finals: dict[str, dict] = {}
    for _ in range(tries):
        for sid in list(pending):
            snap = (await client.get(f"/scans/{sid}")).json()
            if snap["state"] in ("completed", "failed"):
                finals[sid] = snap
                pending.discard(sid)
        if not pending:
            return finals
        await asyncio.sleep(0.25)
    pytest.fail(f"扫描未在时限内结束: {pending}")


async def test_m5_multi_target_concurrent(client, sites):
    fixture_urls = [s.url for s in sites]
    targets = [*fixture_urls, DVWA]

    # 预授权 4 条 → submit 即直通 authorized（并发窗口最大化，不经审批等待）
    expires = (datetime.now(UTC) + timedelta(hours=1)).isoformat()
    for t in targets:
        r = await client.post("/authorizations", json={
            "target_pattern": t.rstrip("/") + "/*",
            "allowed_check_ids": CHECKS,
            "expires_at": expires,
            "approved_by": "test:m5-concurrency",
        })
        assert r.status_code == 201, r.text

    # 一次扇出 4 目标
    t0 = time.monotonic()
    r = await client.post("/scans", json={"targets": targets, "checks": CHECKS})
    assert r.status_code == 202, r.text
    scans = (await client.get("/scans")).json()
    by_target = {s["target"]: s for s in scans}
    assert set(by_target) == set(targets), f"扇出应恰为 4 目标: {sorted(by_target)}"
    sid_of = {t: by_target[t]["scan_id"] for t in targets}
    scan_ids = list(sid_of.values())

    finals = await _wait_terminal(client, scan_ids)
    wall = time.monotonic() - t0

    # ① 4 scan 全 completed
    for sid, snap in finals.items():
        assert snap["state"] == "completed", snap

    traces = {sid: (await client.get(f"/scans/{sid}/trace")).json() for sid in scan_ids}

    # ② 隔离：每 scan 的 http_trace 全部属于自己 target；findings/report 不串
    for url in targets:
        sid = sid_of[url]
        origin = _origin(url)
        others = [_origin(u) for u in targets if u != url]
        http_traces = traces[sid]["http_traces"]
        assert http_traces, f"{url} 应有 probe/crawl/detect trace"
        for h in http_traces:
            assert h["url"].startswith(origin + "/") or h["url"] == origin, (
                f"scan {sid} 出现非本目标请求: {h['url']}")

        rep = (await client.get(f"/scans/{sid}/report")).text
        for o in others:
            assert o not in rep, f"scan {sid} 报告串入了其他目标 {o}"

        total = sum(finals[sid]["findings_summary"].values())
        if url in fixture_urls:
            assert total == 1, f"fixture {url} 应恰 1 条 finding: {finals[sid]}"
            assert "/.git/HEAD" in rep, f"fixture {url} 的命中应为 .git/HEAD"
        else:
            assert total >= 1, f"DVWA 应 ≥1 条 finding: {finals[sid]}"

    # ③ 并发：事件时间窗重叠 + 总墙钟 < 2×最慢单目标
    windows: dict[str, tuple[datetime, datetime]] = {}
    for sid in scan_ids:
        ts = [datetime.fromisoformat(e["ts"]) for e in traces[sid]["events"]]
        assert ts, f"scan {sid} 应有事件流"
        windows[sid] = (min(ts), max(ts))
    durs = {sid: (w[1] - w[0]).total_seconds() for sid, w in windows.items()}
    span = (max(w[1] for w in windows.values())
            - min(w[0] for w in windows.values())).total_seconds()
    overlap = sum(durs.values()) - span  # 串行时恒为 0；并发时 > 0
    assert overlap > 1.0, (
        f"事件时间窗无重叠（overlap={overlap:.2f}s）——多目标未并发执行:\n"
        + "\n".join(f"  {sid}: {d:.1f}s" for sid, d in durs.items()))
    slowest = max(durs.values())
    assert wall < 2 * slowest, (
        f"总墙钟 {wall:.1f}s 不小于 2×最慢单目标（{2 * slowest:.1f}s）——疑似串行")
