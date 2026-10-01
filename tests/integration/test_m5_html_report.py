"""M5 验收：HTML 报告端到端（DVWA + 本地注入目标 → format=html）。

断言：200 + text/html；页面含 finding（检测项与 .git/HEAD 取证可见）；
autoescape 生效——目标内容里埋的 `<script>alert(1)</script>`（经爬虫
harvest 的 href 进入 trace URL）在报告中以 `&lt;script&gt;` 转义出现，
原文不落一字。
"""

import asyncio
import os
import threading
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer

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
INJECT = "<script>alert(1)</script>"
ESCAPED = "&lt;script&gt;alert(1)&lt;/script&gt;"


class _QuietHandler(SimpleHTTPRequestHandler):
    def log_message(self, *_args: object) -> None:
        pass


@pytest.fixture
async def client(tmp_path):
    app = create_app(tmp_path / "m5h.db", http=httpx.AsyncClient(timeout=15.0),
                     skills_dir=tmp_path / "skills")
    async with LifespanManager(app) as lm, httpx.AsyncClient(
        transport=httpx.ASGITransport(app=lm.app), base_url="http://test"
    ) as c:
        yield c


@pytest.fixture
def inject_site(tmp_path):
    """本地目标：.git/HEAD 命中 + index 内嵌带 <script> 的 href（注入载体）。"""
    www = tmp_path / "inject"
    (www / ".git").mkdir(parents=True)
    (www / "index.html").write_text(
        '<html><body><h1>m5-html-fixture</h1>'
        f'<a href="{INJECT}">inject</a></body></html>', encoding="utf-8")
    (www / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    server = ThreadingHTTPServer(("127.0.0.1", 0),
                                  partial(_QuietHandler, directory=str(www)))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    host, port = server.server_address[:2]
    yield f"http://{host}:{port}/"
    server.shutdown()
    server.server_close()


async def _wait_completed(client, scan_ids):
    pending = set(scan_ids)
    for _ in range(280):
        for sid in list(pending):
            snap = (await client.get(f"/scans/{sid}")).json()
            if snap["state"] in ("completed", "failed"):
                pending.discard(sid)
                assert snap["state"] == "completed", snap
        if not pending:
            return
        await asyncio.sleep(0.25)
    pytest.fail(f"扫描未在时限内结束: {pending}")


async def test_m5_html_report_escaped(client, inject_site):
    # 一次扇出 DVWA + 注入目标，走审批回路
    r = await client.post("/scans", json={"targets": [DVWA, inject_site],
                                          "checks": CHECKS})
    assert r.status_code == 202, r.text
    scans = (await client.get("/scans")).json()
    sid_of = {s["target"]: s["scan_id"] for s in scans}
    assert set(sid_of) == {DVWA, inject_site}
    for sid in sid_of.values():
        ap = await client.post(f"/scans/{sid}/approve", json={
            "approved": True, "approved_check_ids": CHECKS, "ttl_days": 30})
        assert ap.status_code == 200, ap.text
    await _wait_completed(client, list(sid_of.values()))

    # 注入目标的 HTML 报告：200 + text/html + finding 可见 + 注入被转义
    resp = await client.get(f"/scans/{sid_of[inject_site]}/report",
                            params={"format": "html"})
    assert resp.status_code == 200
    assert resp.headers["content-type"].startswith("text/html")
    html = resp.text
    assert "sensitive-files" in html, "报告应含检测项"
    assert "/.git/HEAD" in html, "报告应含 .git/HEAD 取证（finding 可见）"
    assert ESCAPED in html, "注入的 <script> 应以转义形式出现在 trace 索引"
    assert INJECT not in html, "原始 <script> 片段不得出现在 HTML 报告"

    # DVWA 报告同样可出 HTML（真机端到端）
    dvwa = await client.get(f"/scans/{sid_of[DVWA]}/report",
                            params={"format": "html"})
    assert dvwa.status_code == 200
    assert dvwa.headers["content-type"].startswith("text/html")
    assert "sensitive-files" in dvwa.text
