"""ANALYZE/TRIAGE/REPORT handler：真实 LLM 路径 + llm=None 三相全降级。

FakeLLM/RecordingGuard 沿 tests/orchestrator/test_m2_pipeline 既有模式
（脚本化回放、出站留痕）；cookies_from_headers 双轨等价钉子沿
test_context_base 的 digest 钉子形态（T6 删旧函数时一并删）。
"""

import json
from pathlib import Path

import pytest

from vulnhound.agents.roles import load_roles
from vulnhound.contracts.authz import GuardDecision
from vulnhound.contracts.engine import BaselineResponse, Entry, Param, SessionInfo, SiteMap
from vulnhound.contracts.errors import LLMUnavailable
from vulnhound.contracts.llm import LLMResponse, Usage
from vulnhound.contracts.results import Finding
from vulnhound.contracts.state import ScanPhase
from vulnhound.orchestrator.phases.analyze import AnalyzeHandler, cookies_from_headers
from vulnhound.orchestrator.phases.base import HandlerDeps, PhaseHandler
from vulnhound.orchestrator.phases.crawl import CrawlHandler
from vulnhound.orchestrator.phases.report import ReportHandler
from vulnhound.orchestrator.phases.triage import TriageHandler
from vulnhound.orchestrator.scan_context import ScanContext
from vulnhound.orchestrator.scheduler import PhaseTask
from vulnhound.store.store import SqliteStore


def _text(content):
    return LLMResponse(content=content, finish_reason="stop",
                       usage=Usage(prompt_tokens=10, completion_tokens=5))


class FakeLLM:
    """按回调出响应的脚本 LLM：complete(request_json) → str | exception。"""

    def __init__(self, script):
        self._script = script

    async def complete(self, messages, *, tools=None, model=None, max_tokens=None):
        payload = json.loads(next(m.content for m in messages if m.role == "user"))
        reply = self._script(payload)
        if isinstance(reply, Exception):
            raise reply
        return _text(reply)


class RecordingGuard:
    """全放行门卫：记录每次出站（req + session）；login 出站回 set-cookie。"""

    def __init__(self):
        self.sent: list[tuple[object, object]] = []

    async def check(self, req, *, ci=None):
        return GuardDecision(allowed=True)

    async def send(self, req, *, session=None, timeout=30.0):
        self.sent.append((req, session))
        headers = {"set-cookie": "PHPSESSID=abc123; path=/"} if req.initiator == "login" else {}
        return BaselineResponse(
            status=200, elapsed_ms=1.0, body_digest="0" * 16,
            body_snippet="welcome-dashboard" if req.initiator == "login" else "",
            headers=headers)


def _sitemap(scan_id="s1"):
    entries = [
        Entry(id=f"{scan_id}:e1", url="http://t/form", method="POST",
              entry_type="form", params=[Param(name="q", location="form")]),
        Entry(id=f"{scan_id}:e2", url="http://t/login", method="GET",
              entry_type="login"),
    ]
    return SiteMap(target_id="http://t/", entries=entries,
                   stats={"pages_crawled": 2})


def _task(phase, scan_id="s1"):
    return PhaseTask(scan_id=scan_id, target="http://t/", phase=phase)


_open_stores: list[SqliteStore] = []


@pytest.fixture(autouse=True)
async def _close_stores():
    """_make 打开的 store 统一收口（SqliteStore 必须显式关）。"""
    yield
    for store in _open_stores:
        await store.__aexit__(None, None, None)
    _open_stores.clear()


async def _make(tmp_path, *, llm=None, script=None, hook=None):
    """(ctx, deps, store, guard, hooks)；sitemap 预入缓存（ANALYZE 缓存命中）。"""
    store = SqliteStore(tmp_path / "agents.db")
    await store.__aenter__()
    _open_stores.append(store)
    guard = RecordingGuard()
    hooks: list = []

    async def report_hook(scan_id, narratives=None):
        hooks.append((scan_id, narratives))
        return Path(f"/tmp/{scan_id}.md")

    deps = HandlerDeps(
        store=store, keeper=guard, registry=None,
        llm=FakeLLM(script) if script else llm,
        roles=load_roles(), report_hook=report_hook if hook else None)
    ctx = ScanContext(scan_id="s1", target="http://t/", store=store,
                      keeper=guard, registry=None)
    ctx.sitemaps["s1"] = _sitemap()
    return ctx, deps, store, guard, hooks


def _analyze(deps):
    return AnalyzeHandler(deps, crawl=CrawlHandler(deps))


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


def test_handlers_satisfy_phase_protocol():
    bare = HandlerDeps(store=None, keeper=None, registry=None)
    assert isinstance(_analyze(bare), PhaseHandler)
    assert isinstance(TriageHandler(bare), PhaseHandler)
    assert isinstance(ReportHandler(bare), PhaseHandler)
    assert _analyze(bare).phase is ScanPhase.ANALYZE
    assert TriageHandler(bare).phase is ScanPhase.TRIAGE
    assert ReportHandler(bare).phase is ScanPhase.REPORT


async def test_analyze_recon_output_and_login_session(tmp_path, monkeypatch):
    """ANALYZE：decisions 落 ctx.recon_outputs、LoginPlan→SessionInfo、会话注入。"""
    monkeypatch.setenv("VH_LAB_USER", "admin")
    monkeypatch.setenv("VH_LAB_PASS", "password")
    ctx, deps, _, guard, _ = await _make(tmp_path, script=lambda p: _recon_json(True))

    await _analyze(deps).handle(ctx, _task(ScanPhase.ANALYZE))

    assert ctx.recon_outputs["s1"].decisions[0].entry_id == "s1:e1"
    assert ctx.sessions["s1"].cookies == {"PHPSESSID": "abc123"}
    assert ctx.sessions["s1"].established_by == "recon_agent"
    login_reqs = [r for r, _ in guard.sent if r.initiator == "login"]
    assert login_reqs and login_reqs[0].body == "username=admin&password=password"
    assert login_reqs[0].content_type == "application/x-www-form-urlencoded"
    # 后续出站（send_for）自动携带会话
    from vulnhound.contracts.authz import OutboundRequest

    await ctx.send_for("s1")(OutboundRequest(
        url="http://t/x", method="GET", initiator="test", scan_id="s1"))
    assert guard.sent[-1][1] is ctx.sessions["s1"]


async def test_analyze_login_plan_skipped_when_session_exists(tmp_path, monkeypatch):
    """M3 语义：已有会话（RECON 配置登录）时 LoginPlan 不再执行。"""
    monkeypatch.setenv("VH_LAB_USER", "admin")
    monkeypatch.setenv("VH_LAB_PASS", "password")
    ctx, deps, _, guard, _ = await _make(tmp_path, script=lambda p: _recon_json(True))
    existing = SessionInfo(cookies={"CFG": "1"}, headers={}, established_by="config")
    ctx.sessions["s1"] = existing

    await _analyze(deps).handle(ctx, _task(ScanPhase.ANALYZE))

    assert ctx.sessions["s1"] is existing  # 会话不被覆盖
    assert not [r for r, _ in guard.sent if r.initiator == "login"]  # 零登录出站


async def test_analyze_without_llm_is_noop(tmp_path):
    """降级：llm=None 时 ANALYZE 不调 agent、无会话（M1 行为）。"""
    ctx, deps, _, guard, _ = await _make(tmp_path, llm=None)
    await _analyze(deps).handle(ctx, _task(ScanPhase.ANALYZE))
    assert ctx.recon_outputs == {}
    assert ctx.sessions == {}
    assert not guard.sent


async def _seed_verified(store, scan_id="s1"):
    await store.create_scan("http://t/", [])
    await store.upsert_finding(Finding(
        id=f"{scan_id}:f1", scan_id=scan_id, check_id="xss-reflected",
        entry_id=f"{scan_id}:e1", severity="high", status="verified"))
    return f"{scan_id}:f1"


async def test_triage_real_llm_writes_verdict_reason_and_traces(tmp_path):
    """TRIAGE：TriageOutput 判定落库（非降级文案）+ agent_traces 落行。"""

    def script(payload):
        return json.dumps({"finding_id": payload["finding"]["id"],
                           "verdict": "confirmed",
                           "reason": "响应正文含回显 payload，与基线差异明确"},
                          ensure_ascii=False)

    ctx, deps, store, _, _ = await _make(tmp_path, script=script)
    await _seed_verified(store)
    await TriageHandler(deps).handle(ctx, _task(ScanPhase.TRIAGE))
    rows = (await store.get_trace_timeline("s1")).agent_traces
    assert rows and rows[0].role == "triage"
    f = (await store.get_findings("s1"))[0]
    assert (f.status, f.triage_reason) == (
        "confirmed", "响应正文含回显 payload，与基线差异明确")


async def test_triage_llm_failure_degrades_review(tmp_path):
    """TRIAGE：LLM 配置了但不可用 → needs_review + 具体降级原因。"""
    ctx, deps, store, _, _ = await _make(
        tmp_path, script=lambda p: LLMUnavailable("网络错误: boom"))
    await _seed_verified(store)
    await TriageHandler(deps).handle(ctx, _task(ScanPhase.TRIAGE))
    f = (await store.get_findings("s1"))[0]
    assert (f.status, f.triage_reason) == ("needs_review", "LLM 降级：网络错误: boom")


async def test_triage_without_llm_keeps_m1_text(tmp_path):
    """降级回归：无 LLM 时 verified 全部 needs_review（M1 文案原样）。"""
    ctx, deps, store, _, _ = await _make(tmp_path, llm=None)
    await _seed_verified(store)
    await TriageHandler(deps).handle(ctx, _task(ScanPhase.TRIAGE))
    f = (await store.get_findings("s1"))[0]
    assert (f.status, f.triage_reason) == ("needs_review", "LLM 未配置：M1 降级研判")


async def test_triage_fetch_seam_injectable(tmp_path):
    """领地修复回归（r1）：基线采集经构造注入被真实使用——agents 系
    handler 不依赖 engine 的 fetch_baseline 实现（默认值仅为兼容）。"""

    def script(payload):
        return json.dumps({"finding_id": payload["finding"]["id"],
                           "verdict": "false_positive", "reason": "与基线无差异"},
                          ensure_ascii=False)

    ctx, deps, store, _, _ = await _make(tmp_path, script=script)
    await _seed_verified(store)
    fetched: list[str] = []

    async def spy_fetch(entry, send, *, scan_id="", initiator="baseline"):
        fetched.append(entry.id)
        return BaselineResponse(status=200, elapsed_ms=1.0, body_digest="0" * 16,
                                body_snippet="ok")

    await TriageHandler(deps, fetch=spy_fetch).handle(ctx, _task(ScanPhase.TRIAGE))
    assert fetched == ["s1:e1"]  # 注入的采集器被真实调用（非默认实现）
    f = (await store.get_findings("s1"))[0]
    assert (f.status, f.triage_reason) == ("false_positive", "与基线无差异")


async def test_report_narratives_flow_to_hook(tmp_path):
    """REPORT：ReportOutput.sections → narratives 映射传 report_hook。"""

    def script(payload):
        sections = [{"scope": "overview", "text": "本次扫描确认 1 处反射型 XSS。"}]
        sections += [{"scope": "finding", "finding_id": f["id"],
                      "text": f"该 {f['check_id']} 可被利用窃取会话。"}
                     for f in payload["findings"]]
        return json.dumps({"sections": sections}, ensure_ascii=False)

    ctx, deps, store, _, hooks = await _make(tmp_path, script=script, hook=True)
    await store.create_scan("http://t/", ["xss-reflected"])
    sid = (await store.list_scans())[0].id
    await store.upsert_finding(Finding(
        id="s1:f1", scan_id=sid, check_id="xss-reflected", entry_id="s1:e1",
        severity="high", status="confirmed"))
    # handler 一律以 task.scan_id 为键（ctx.scan_id 不参与本相位）
    await ReportHandler(deps).handle(ctx, _task(ScanPhase.REPORT, scan_id=sid))
    assert hooks == [(sid, {"s1:f1": "该 xss-reflected 可被利用窃取会话。"})]


async def test_report_without_llm_passes_none(tmp_path):
    """降级回归：无 LLM → 钩子收到 None（纯模板路径，M1 行为）。"""
    ctx, deps, store, _, hooks = await _make(tmp_path, llm=None, hook=True)
    await _seed_verified(store)
    await store.upsert_finding(Finding(
        id="s1:f1", scan_id="s1", check_id="xss-reflected", entry_id="s1:e1",
        severity="high", status="needs_review"))
    await ReportHandler(deps).handle(ctx, _task(ScanPhase.REPORT))
    assert hooks == [("s1", None)]


async def test_report_without_hook_is_noop(tmp_path):
    """report_hook 未注入：REPORT 直接返回（无钩子可调）。"""
    ctx, deps, store, _, _ = await _make(tmp_path, llm=None, hook=False)
    await _seed_verified(store)
    await ReportHandler(deps).handle(ctx, _task(ScanPhase.REPORT))  # 不抛即通过


def test_cookies_from_headers_matches_pipeline_during_dual_track():
    """钉死：analyze 侧 cookies_from_headers 与 pipeline._cookies_from_headers
    字节等价（双轨窗口防漂移；T6 删旧函数时一并删除本测试）。"""
    from vulnhound.orchestrator import pipeline

    cases = [
        {"Set-Cookie": "PHPSESSID=abc; Path=/; HttpOnly",
         "Content-Type": "text/html"},
        {"content-type": "text/html"},
        {"set-cookie": "a=1; Path=/", "Set-Cookie": "b=2"},
        {"Set-Cookie": "malformed-no-eq"},
        {"Set-Cookie": "  spaced =  v  ; Path=/"},
    ]
    for headers in cases:
        assert cookies_from_headers(headers) == pipeline._cookies_from_headers(headers)
