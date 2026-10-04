"""M2 智能层接线测试：ANALYZE/TRIAGE/REPORT 三 phase 的真实 LLM 路径与降级回归。

FakeLLM 脚本化回放（不发真包）；guard 记录出站与会话注入；
降级断言保证"拔掉 LLM 依旧完整"（M2 任务⑥）。
T6 起走分发器 executor：scan 级状态经 ex._ctx_for(task)（per-scan
ScanContext）预种/断言——等价旧 executor 的 _sitemaps/_recon/_sessions 直取。
"""

import json

import pytest

from vulnhound.contracts.authz import GuardDecision
from vulnhound.contracts.engine import BaselineResponse, Entry, Param, SiteMap
from vulnhound.contracts.errors import LLMUnavailable
from vulnhound.contracts.llm import LLMResponse, Usage
from vulnhound.contracts.results import Finding
from vulnhound.contracts.state import ScanPhase
from vulnhound.orchestrator.agent_wiring import LLMEnv
from vulnhound.orchestrator.phases.analyze import cookies_from_headers
from vulnhound.orchestrator.phases.base import sitemap_digest
from vulnhound.orchestrator.pipeline import ScanPipelineExecutor
from vulnhound.orchestrator.scheduler import PhaseTask
from vulnhound.store.store import SqliteStore


def _text(content):
    return LLMResponse(content=content, finish_reason="stop",
                       usage=Usage(prompt_tokens=10, completion_tokens=5))


class FakeLLM:
    """按回调出响应的脚本 LLM：complete(request_json) → str | exception。"""

    def __init__(self, script):
        self._script = script
        self.calls: list[dict] = []

    async def complete(self, messages, *, tools=None, model=None, max_tokens=None):
        payload = json.loads(next(m.content for m in messages if m.role == "user"))
        self.calls.append(payload)
        reply = self._script(payload)
        if isinstance(reply, Exception):
            raise reply
        return _text(reply)


class RecordingGuard:
    """全放行门卫：记录每次出站（url + session 是否注入）。"""

    def __init__(self):
        self.sent: list[tuple[object, object]] = []  # (req, session)

    async def check(self, req, *, ci=None):
        return GuardDecision(allowed=True)

    async def send(self, req, *, session=None, timeout=30.0):
        self.sent.append((req, session))
        headers = {"set-cookie": "PHPSESSID=abc123; path=/"} if req.initiator == "login" else {}
        return BaselineResponse(
            status=200, elapsed_ms=1.0, body_digest="0" * 16,
            body_snippet="welcome-dashboard" if req.initiator == "login" else "",
            headers=headers)


class StubRegistry:
    """单检测项注册表：detector 对表单入口产候选，verifier 一律确认。"""

    def checks(self):
        from vulnhound.contracts.vulndb import CheckDef
        return [CheckDef(id="xss-reflected", name="XSS", severity="high",
                         cwe="CWE-79", applies_to=["form", "url"],
                         detector="x", verifier="y", payloads=[],
                         remediation="过滤输出")]

    def get(self, check_id):
        return self.checks()[0]

    def make_detector(self, check_id):
        class Det:
            check_id = "xss-reflected"

            async def detect(self, entry, baseline, ctx):
                from vulnhound.contracts.engine import CandidateFinding
                if entry.entry_type != "form":
                    return []
                return [CandidateFinding(
                    id=f"{ctx.scan_id}:f1", check_id="xss-reflected",
                    entry_id=entry.id,
                    evidence_id=f"{ctx.scan_id}:ev1", matched_signal="echo",
                    confidence="medium")]

        return Det()

    def make_verifier(self, check_id):
        class Ver:
            async def verify(self, cand, ctx):
                from vulnhound.contracts.engine import Verdict
                return Verdict(candidate_id=cand.id, result="confirmed")

        return Ver()


def _task(scan_id="s1", target="http://t/"):
    return PhaseTask(scan_id=scan_id, target=target, phase=ScanPhase.DETECT)


def _sitemap(scan_id="s1"):
    entries = [
        Entry(id=f"{scan_id}:e1", url="http://t/form", method="POST",
              entry_type="form", params=[Param(name="q", location="form")]),
        Entry(id=f"{scan_id}:e2", url="http://t/login", method="GET",
              entry_type="login"),
    ]
    return SiteMap(target_id="http://t/", entries=entries,
                   stats={"pages_crawled": 2})


@pytest.fixture
async def make(tmp_path):
    made = []

    async def _make(*, llm=None, script=None):
        store = SqliteStore(tmp_path / "m2.db")
        await store.__aenter__()
        guard = RecordingGuard()
        hooks: list = []

        async def hook(scan_id, narratives=None):
            hooks.append((scan_id, narratives))
            from pathlib import Path
            return Path(f"/tmp/{scan_id}.md")

        ex = ScanPipelineExecutor(guard, store, StubRegistry(),
                                  report_hook=hook,
                                  llm=FakeLLM(script) if script else llm)
        made.append((store, ex))
        return ex, store, guard, hooks

    yield _make
    for store, _ in made:
        await store.__aexit__(None, None, None)


def _recon_json(login=False):
    decisions = [
        {"entry_id": "s1:e1", "testable": True, "reason": "表单可测",
         "priority": "high"},
        {"entry_id": "s1:e2", "testable": False, "reason": "登录口非检测目标",
         "priority": "low"},
    ]
    out = {"decisions": decisions}
    if login:
        out["login_plan"] = {
            "login_url": "http://t/login", "credentials_ref": "lab",
            "verify_selector": "welcome-dashboard"}
    return json.dumps(out, ensure_ascii=False)


async def test_analyze_recon_output_and_login_session(make, monkeypatch):
    """ANALYZE：sitemap 摘要进 prompt、decisions 落缓存、LoginPlan→SessionInfo。"""
    monkeypatch.setenv("VH_LAB_USER", "admin")
    monkeypatch.setenv("VH_LAB_PASS", "password")
    ex, _, guard, _ = await make(script=_recon_json)
    task = PhaseTask(scan_id="s1", target="http://t/", phase=ScanPhase.ANALYZE)
    ctx = ex._ctx_for(task)
    ctx.sitemaps["s1"] = _sitemap()

    await ex.execute(task)

    assert "s1:e1" in ctx.recon_outputs["s1"].decisions[0].entry_id
    assert ctx.sessions["s1"].cookies == {"PHPSESSID": "abc123"}
    # 登录出站带 body 与表单 content_type，initiator 归因 login
    login_reqs = [r for r, _ in guard.sent if r.initiator == "login"]
    assert login_reqs and login_reqs[0].body == "username=admin&password=password"
    assert login_reqs[0].content_type == "application/x-www-form-urlencoded"
    # 后续出站（send_for）自动携带会话
    send = ctx.send_for("s1")
    await send(_probe_req("http://t/x"))
    assert guard.sent[-1][1] is ctx.sessions["s1"]


def _probe_req(url):
    from vulnhound.contracts.authz import OutboundRequest
    return OutboundRequest(url=url, method="GET", initiator="test", scan_id="s1")


async def test_analyze_without_llm_is_noop(make):
    """降级：llm=None 时 ANALYZE 不调 agent、无会话（M1 行为）。"""
    ex, _, guard, _ = await make(llm=None)
    task = PhaseTask(scan_id="s1", target="http://t/", phase=ScanPhase.ANALYZE)
    ex._ctx_for(task).sitemaps["s1"] = _sitemap()
    await ex.execute(task)
    assert not ex._ctx_for(task).recon_outputs
    assert not ex._ctx_for(task).sessions
    assert not guard.sent


async def test_detect_skips_untestable_entries(make):
    """DETECT：Recon 标记不可测的入口跳过（e2 是 login，e1 产出候选）。"""
    ex, store, _, _ = await make(llm=None)
    await store.create_scan("http://t/", ["xss-reflected"])
    sid = (await store.list_scans())[0].id
    task = PhaseTask(scan_id=sid, target="http://t/", phase=ScanPhase.DETECT)
    ex._ctx_for(task).sitemaps[sid] = _sitemap()
    await ex.execute(task)
    findings = await store.get_findings(sid)
    assert [f.entry_id for f in findings] == ["s1:e1"]


async def test_triage_real_llm_writes_verdict_reason_and_traces(make):
    """TRIAGE：真实判定落库（triage_reason 非降级文案）+ agent_traces 落行。"""

    def script(payload):
        assert "finding" in payload
        return json.dumps({"finding_id": payload["finding"]["id"],
                           "verdict": "confirmed",
                           "reason": "响应正文含回显 payload，与基线差异明确"},
                          ensure_ascii=False)

    ex, store, _, _ = await make(script=script)
    task = PhaseTask(scan_id="s1", target="http://t/", phase=ScanPhase.TRIAGE)
    ex._ctx_for(task).sitemaps["s1"] = _sitemap()
    await store.create_scan("http://t/", [])
    await store.upsert_finding(Finding(
        id="s1:f1", scan_id="s1", check_id="xss-reflected", entry_id="s1:e1",
        severity="high", status="verified"))
    await ex.execute(task)
    rows = (await store.get_trace_timeline("s1")).agent_traces
    # Agent 段：attack 深挖在前（若接线），triage 研判在后
    assert "triage" in [r.role for r in rows]
    f = (await store.get_findings("s1"))[0]
    assert f.status == "confirmed"
    assert f.triage_reason == "响应正文含回显 payload，与基线差异明确"


async def test_triage_llm_failure_degrades_review(make):
    """TRIAGE：LLM 配置了但不可用 → needs_review + 具体降级原因。"""
    ex, store, _, _ = await make(script=lambda p: LLMUnavailable("网络错误: boom"))
    await store.create_scan("http://t/", [])
    await store.upsert_finding(Finding(
        id="s1:f1", scan_id="s1", check_id="xss-reflected", entry_id="s1:e1",
        severity="high", status="verified"))
    await ex.execute(PhaseTask(scan_id="s1", target="http://t/",
                               phase=ScanPhase.TRIAGE))
    f = (await store.get_findings("s1"))[0]
    assert f.status == "needs_review"
    assert f.triage_reason == "LLM 降级：网络错误: boom"


async def test_triage_without_llm_keeps_m1_text(make):
    """降级回归：无 LLM 时保持 M1 文案（M1 验收不破）。"""
    ex, store, _, _ = await make(llm=None)
    await store.create_scan("http://t/", [])
    await store.upsert_finding(Finding(
        id="s1:f1", scan_id="s1", check_id="xss-reflected", entry_id="s1:e1",
        severity="high", status="verified"))
    await ex.execute(PhaseTask(scan_id="s1", target="http://t/",
                               phase=ScanPhase.TRIAGE))
    f = (await store.get_findings("s1"))[0]
    assert f.status == "needs_review"
    assert f.triage_reason == "LLM 未配置：M1 降级研判"


async def test_report_narratives_flow_to_hook(make):
    """REPORT：ReportOutput.sections → narratives 映射进报告钩子。"""

    def script(payload):
        assert "findings" in payload
        sections = [{"scope": "overview", "text": "本次扫描确认 1 处反射型 XSS。"}]
        sections += [{"scope": "finding", "finding_id": f["id"],
                      "text": f"该 {f['check_id']} 可被利用窃取会话。"}
                     for f in payload["findings"]]
        return json.dumps({"sections": sections}, ensure_ascii=False)

    ex, store, _, hooks = await make(script=script)
    await store.create_scan("http://t/", ["xss-reflected"])
    sid = (await store.list_scans())[0].id
    await store.upsert_finding(Finding(
        id="s1:f1", scan_id=sid, check_id="xss-reflected", entry_id="s1:e1",
        severity="high", status="confirmed"))
    await ex.execute(PhaseTask(scan_id=sid, target="http://t/",
                               phase=ScanPhase.REPORT))
    assert hooks == [(sid, {"s1:f1": "该 xss-reflected 可被利用窃取会话。"})]


async def test_report_without_llm_passes_none(make):
    """降级回归：无 LLM → 钩子收到 None（纯模板路径，M1 行为）。"""
    ex, store, _, hooks = await make(llm=None)
    await store.create_scan("http://t/", [])
    await store.upsert_finding(Finding(
        id="s1:f1", scan_id="s1", check_id="xss-reflected", entry_id="s1:e1",
        severity="high", status="needs_review"))
    await ex.execute(PhaseTask(scan_id="s1", target="http://t/",
                               phase=ScanPhase.REPORT))
    assert hooks == [("s1", None)]


def test_sitemap_digest_shape():
    digest = sitemap_digest(_sitemap())
    assert "stats=" in digest and "s1:e1 [form] POST http://t/form" in digest
    assert "q@form=?" in digest


def test_cookies_from_headers():
    got = cookies_from_headers({"Set-Cookie": "PHPSESSID=abc; Path=/; HttpOnly",
                                "Content-Type": "text/html"})
    assert got == {"PHPSESSID": "abc"}
    assert cookies_from_headers({"content-type": "text/html"}) == {}


def test_llm_env_all_or_nothing():
    full = {"VH_LLM_BASE_URL": "http://x/v1", "VH_LLM_API_KEY": "k",
            "VH_LLM_MODEL": "m"}
    assert LLMEnv.from_env(full) == LLMEnv("http://x/v1", "k", "m")
    for missing in ("VH_LLM_BASE_URL", "VH_LLM_API_KEY", "VH_LLM_MODEL"):
        assert LLMEnv.from_env({k: v for k, v in full.items() if k != missing}) is None
    assert LLMEnv.from_env({}) is None
    assert LLMEnv.from_env({k: "  " for k in full}) is None  # 空白视同缺失
