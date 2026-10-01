"""M2 验收：智能层接线真机竖切（ANALYZE/TRIAGE/REPORT 三 phase 真实 LLM 路径）。

验收（boundaries.md M2）：
- triage_reason 为真实判定理由（非降级文案）且 agent_traces ≥ 3 行
- 报告含叙事段落
- 拔掉 LLM 配置重跑仍 completed（降级不破，M2 任务⑥）
LLM 用脚本化假实现（走完整 AgentSession/工具池/trace 链路，不发真 LLM 包）；
真机 LLM 验收由 VH_LLM_* 环境变量驱动同一管线。
"""

import asyncio
import json
import os
from pathlib import Path

import httpx
import pytest
from asgi_lifespan import LifespanManager

from vulnhound.api.app import create_app
from vulnhound.contracts.llm import LLMResponse, Usage

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(os.environ.get("VH_LAB") != "1",
                       reason="需要 DVWA 靶场（VH_LAB=1）"),
]
DVWA = "http://localhost:8080/"

TRIAGE_REASON = "响应正文直接暴露敏感文件内容，与基线差异明确，判定真实存在"
NARRATIVE_TEXT = "该暴露可被未认证攻击者直接读取，应立即收敛目录权限"


def _dispatch_reply(payload: dict) -> str:
    """按任务形态生成分发脚本（mock 服务器与内存 Fake 共用）。"""
    if "sitemap_digest" in payload:  # ReconTask
        return json.dumps({"decisions": [], "login_plan": None})
    if "finding" in payload:  # TriageTask
        return json.dumps({
            "finding_id": payload["finding"]["id"], "verdict": "confirmed",
            "reason": TRIAGE_REASON}, ensure_ascii=False)
    if "findings" in payload:  # ReportTask
        sections = [{"scope": "overview", "text": "本次扫描经 LLM 研判确认以下风险。"}]
        sections += [{"scope": "finding", "finding_id": f["id"],
                      "text": NARRATIVE_TEXT} for f in payload["findings"]]
        return json.dumps({"sections": sections}, ensure_ascii=False)
    raise AssertionError(f"未识别的任务形态: {list(payload)}")


class OpenAICompatMockServer:
    """本地 OpenAI 兼容 /chat/completions 服务（真实 HTTP socket，线程承载）。"""

    def __init__(self):
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                user = next(m["content"] for m in body["messages"]
                            if m["role"] == "user")
                reply = {"choices": [{"message": {
                    "content": _dispatch_reply(json.loads(user))},
                    "finish_reason": "stop"}],
                    "usage": {"prompt_tokens": 10, "completion_tokens": 5}}
                data = json.dumps(reply, ensure_ascii=False).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *args):
                pass

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)

    @property
    def base_url(self) -> str:
        host, port = self._server.server_address[:2]
        return f"http://{host}:{port}/v1"

    def start(self) -> None:
        import threading
        t = threading.Thread(target=self._server.serve_forever, daemon=True)
        t.start()

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()


def _text(content):
    return LLMResponse(content=content, finish_reason="stop",
                       usage=Usage(prompt_tokens=10, completion_tokens=5))


class ScriptedLLM:
    """内存版脚本 LLM（走 AgentSession 全链路但不发 HTTP 包）。"""

    def __init__(self):
        self.calls: list[dict] = []

    async def complete(self, messages, *, tools=None, model=None, max_tokens=None):
        payload = json.loads(next(m.content for m in messages if m.role == "user"))
        self.calls.append(payload)
        return _text(_dispatch_reply(payload))


async def _run_scan(client, llm_needed=True):
    r = await client.post("/scans", json={
        "targets": [DVWA], "checks": ["sensitive-files"]})
    assert r.status_code == 202, r.text
    sid = r.json()["scan_id"]
    await client.post(f"/scans/{sid}/approve", json={
        "approved": True, "approved_check_ids": ["sensitive-files"], "ttl_days": 30})
    st = {}
    for _ in range(400):
        st = (await client.get(f"/scans/{sid}")).json()
        if st["state"] in ("completed", "failed"):
            break
        await asyncio.sleep(0.25)
    assert st["state"] == "completed", st
    return sid, st


async def test_m2_llm_triage_narrative_traces(tmp_path):
    """有 LLM：真实研判理由落库 + agent_traces≥3 + 报告含叙事段落。"""
    llm = ScriptedLLM()
    app = create_app(tmp_path / "m2a.db", ci=False,
                     http=httpx.AsyncClient(timeout=15.0), llm=llm)
    async with LifespanManager(app) as lm, httpx.AsyncClient(
        transport=httpx.ASGITransport(app=lm.app), base_url="http://test"
    ) as client:
        sid, st = await _run_scan(client)
        assert sum(st["findings_summary"].values()) >= 1
        runtime = app.state.runtime

        # ① triage_reason 真实（非降级文案）
        findings = await runtime.store.get_findings(sid)
        assert findings, "M2 竖切应至少产出 1 个 finding"
        assert all(f.triage_reason == TRIAGE_REASON for f in findings), findings

        # ② agent_traces ≥ 3（recon + 每finding triage + report，每次调用一行）
        view = await runtime.store.get_trace_timeline(sid)
        assert len(view.agent_traces) >= 3, len(view.agent_traces)
        roles = {t.role for t in view.agent_traces}
        assert {"recon", "triage", "report"} <= roles

        # ③ 报告含叙事段落
        reports = sorted(Path(".vh/reports").glob(f"scan-{sid}*.md"))
        assert reports, "报告必须产出"
        content = reports[-1].read_text(encoding="utf-8")
        assert NARRATIVE_TEXT in content


async def test_m2_pull_llm_still_completes(tmp_path):
    """拔掉 LLM：三 phase 走降级路径，扫描仍 completed（M2 任务⑥回归）。"""
    app = create_app(tmp_path / "m2b.db", ci=False,
                     http=httpx.AsyncClient(timeout=15.0), llm=None)
    async with LifespanManager(app) as lm, httpx.AsyncClient(
        transport=httpx.ASGITransport(app=lm.app), base_url="http://test"
    ) as client:
        sid, _st = await _run_scan(client)
        runtime = app.state.runtime
        findings = await runtime.store.get_findings(sid)
        assert findings
        assert all(f.status == "needs_review" for f in findings)
        assert all(f.triage_reason == "LLM 未配置：M1 降级研判" for f in findings)
        view = await runtime.store.get_trace_timeline(sid)
        assert view.agent_traces == []  # 降级路径不产生 LLM 调用


async def test_m2_env_wired_llm_over_real_http(tmp_path, monkeypatch):
    """env 全量接线 → 真实 HTTP：VH_LLM_* 构建客户端打真 socket（OpenAI 兼容）。

    与真机 LLM 验收同一链路——把 base_url/key 换成真实服务商即为线上验收。
    """
    server = OpenAICompatMockServer()
    server.start()
    monkeypatch.setenv("VH_LLM_BASE_URL", server.base_url)
    monkeypatch.setenv("VH_LLM_API_KEY", "test-key")
    monkeypatch.setenv("VH_LLM_MODEL", "mock-model")
    try:
        app = create_app(tmp_path / "m2c.db", ci=False,  # llm 缺省 → 读 env
                         http=httpx.AsyncClient(timeout=15.0))
        async with LifespanManager(app) as lm, httpx.AsyncClient(
            transport=httpx.ASGITransport(app=lm.app), base_url="http://test"
        ) as client:
            sid, _st = await _run_scan(client)
            runtime = app.state.runtime
            assert runtime.scheduler._executor._deps.llm is not None  # env 三变量生效
            findings = await runtime.store.get_findings(sid)
            assert findings
            assert all(f.triage_reason == TRIAGE_REASON for f in findings)
            view = await runtime.store.get_trace_timeline(sid)
            assert len(view.agent_traces) >= 3
    finally:
        server.stop()
