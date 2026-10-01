"""DETECT/VERIFY handler：候选/证据/finding 落库 + login 入口排除 + verdict 映射。

出站夹具沿用 tests/engine 的 ScriptedSend（脚本化响应、全请求留痕）；
AllowKeeper 只把 check 包成全放行（授权/RATE_LIMITED 语义在 base 侧钉死，
此处不重复覆盖）。store 用真 SqliteStore tmp（evidence 断言走取证链读侧）。
"""

import pytest

from tests.engine.helpers import ScriptedSend, resp
from vulnhound.contracts.agent_io import EntryDecision, ReconOutput
from vulnhound.contracts.authz import GuardDecision, OutboundRequest
from vulnhound.contracts.engine import (
    CandidateFinding,
    Entry,
    Param,
    SiteMap,
    Verdict,
)
from vulnhound.contracts.state import ScanPhase
from vulnhound.contracts.vulndb import CheckDef
from vulnhound.orchestrator.phases.base import HandlerDeps, PhaseHandler
from vulnhound.orchestrator.phases.crawl import CrawlHandler
from vulnhound.orchestrator.phases.detect import DetectHandler
from vulnhound.orchestrator.phases.verify import VerifyHandler
from vulnhound.orchestrator.scan_context import ScanContext
from vulnhound.orchestrator.scheduler import PhaseTask
from vulnhound.store.store import SqliteStore

CHECK = CheckDef(id="xss-reflected", name="XSS", severity="high", cwe="CWE-79",
                 applies_to=["form"], detector="x", verifier="y", payloads=[],
                 remediation="过滤输出")


class AllowKeeper:
    """ScriptedSend 的 GateKeeper 形状：check 全放行，send 即脚本本体。"""

    def __init__(self, send: ScriptedSend) -> None:
        self.send = send

    async def check(self, req, *, ci=None) -> GuardDecision:
        return GuardDecision(allowed=True)


class EvidenceSpyStore:
    """evidence 落库侧观察（ProbeSpyStore 同模式）：记录 save_evidence 实参。
    键约定：首参=外键 Finding.id，ev.id=证据自身 id（读侧链路由
    test_evidence_chain.py 钉死，此处断言写入侧精确实参）。"""

    def __init__(self, real: SqliteStore) -> None:
        self.real = real
        self.saved: list[tuple[str, object]] = []

    async def save_evidence(self, finding_id, ev):
        self.saved.append((finding_id, ev))
        return await self.real.save_evidence(finding_id, ev)

    def __getattr__(self, name):
        return getattr(self.real, name)


class StubDetector:
    """对表单入口产一个候选（trace_ids 直连 + trigger_request 快照）。"""

    async def detect(self, entry, baseline, engine_ctx):
        if entry.entry_type != "form":
            return []
        return [CandidateFinding(
            id=f"{engine_ctx.scan_id}:f1", check_id="xss-reflected",
            entry_id=entry.id, evidence_id=f"{engine_ctx.scan_id}:ev1",
            matched_signal="echo", confidence="medium",
            trigger_request=OutboundRequest(
                url=entry.url, method="POST", initiator="detector",
                scan_id=engine_ctx.scan_id),
            trace_ids=[f"{engine_ctx.scan_id}:tr1", f"{engine_ctx.scan_id}:tr2"])]


class StubVerifier:
    def __init__(self, result: str, note: str | None) -> None:
        self._result, self._note = result, note

    async def verify(self, cand, engine_ctx) -> Verdict:
        return Verdict(candidate_id=cand.id, result=self._result,
                       note=self._note)


class StubRegistry:
    """单检测项注册表；verifier 按 fixture 注入的判定脚本化。"""

    def __init__(self, verifier: StubVerifier | None = None) -> None:
        self.verifier = verifier or StubVerifier("confirmed", None)

    def checks(self) -> list[CheckDef]:
        return [CHECK]

    def get(self, check_id: str) -> CheckDef:
        return CHECK

    def make_detector(self, check_id: str) -> StubDetector:
        return StubDetector()

    def make_verifier(self, check_id: str) -> StubVerifier:
        return self.verifier


def _sitemap(scan_id: str) -> SiteMap:
    """e1=可测表单；e2=login 入口（会话自举口）；e3=url（applies 不命中）；
    e4=表单但被 recon 判不可测。"""
    return SiteMap(target_id="http://t/", entries=[
        Entry(id=f"{scan_id}:e1", url="http://t/form", method="POST",
              entry_type="form", params=[Param(name="q", location="form")]),
        Entry(id=f"{scan_id}:e2", url="http://t/login", method="GET",
              entry_type="login"),
        Entry(id=f"{scan_id}:e3", url="http://t/page", method="GET",
              entry_type="url"),
        Entry(id=f"{scan_id}:e4", url="http://t/other", method="POST",
              entry_type="form", params=[Param(name="q", location="form")]),
    ], stats={"pages_crawled": 4})


def _recon(scan_id: str) -> ReconOutput:
    return ReconOutput(decisions=[
        EntryDecision(entry_id=f"{scan_id}:e4", testable=False,
                      reason="不可测", priority="low"),
    ], login_plan=None)


def test_handlers_satisfy_phase_protocol():
    bare = HandlerDeps(store=None, keeper=None, registry=None)
    crawl = CrawlHandler(bare)
    assert isinstance(DetectHandler(bare, crawl=crawl), PhaseHandler)
    assert isinstance(VerifyHandler(bare, crawl=crawl), PhaseHandler)
    assert DetectHandler(bare, crawl=crawl).phase is ScanPhase.DETECT
    assert VerifyHandler(bare, crawl=crawl).phase is ScanPhase.VERIFY


async def test_detect_skips_login_and_persists(tmp_path):
    """login 入口与不可测入口被跳过；evidence.http_trace_ids 直连候选 trace。"""
    store = EvidenceSpyStore(SqliteStore(tmp_path / "detect.db"))
    await store.real.__aenter__()
    try:
        send = ScriptedSend().on("http://t/form", resp(body="<html>x</html>"))
        scan_id = (await store.create_scan("http://t/", [])).id
        deps = HandlerDeps(store=store, keeper=AllowKeeper(send),
                           registry=StubRegistry())
        ctx = ScanContext(scan_id=scan_id, target="http://t/", store=store,
                          keeper=deps.keeper, registry=deps.registry)
        ctx.sitemaps[scan_id] = _sitemap(scan_id)  # 缓存命中：DETECT 不重爬
        ctx.recon_outputs[scan_id] = _recon(scan_id)
        task = PhaseTask(scan_id=scan_id, target="http://t/",
                         phase=ScanPhase.DETECT)
        await DetectHandler(deps, crawl=CrawlHandler(deps)).handle(ctx, task)

        findings = await store.get_findings(scan_id)
        assert [f.entry_id for f in findings] == [f"{scan_id}:e1"]  # e2/e3/e4 排除
        f = findings[0]
        assert (f.status, f.check_id, f.severity, f.cwe) == (
            "candidate", "xss-reflected", "high", "CWE-79")

        # trace 直连：外键=cand.id（Finding.id），http_trace_ids 原样取候选 trace_ids
        assert [(fid, ev.http_trace_ids) for fid, ev in store.saved] == [
            (f"{scan_id}:f1", [f"{scan_id}:tr1", f"{scan_id}:tr2"])]
        ev = store.saved[0][1]
        assert ev.request_snippet == "POST http://t/form"
        assert ev.poc_steps == ["echo"]

        cands = ctx.candidates[scan_id]  # VERIFY 消费的 scan 级缓存
        assert [c.id for c in cands] == [f"{scan_id}:f1"]
        assert send.urls() == ["http://t/form"]  # 只对命中入口发基线请求
    finally:
        await store.real.__aexit__(None, None, None)


async def test_detect_without_sitemap_is_noop(tmp_path):
    """sitemap 缺席（如 CRAWL 未跑）：DETECT 不发任何请求、零候选。"""
    store = SqliteStore(tmp_path / "detect2.db")
    await store.__aenter__()
    try:
        send = ScriptedSend()
        scan_id = (await store.create_scan("http://t/", [])).id
        deps = HandlerDeps(store=store, keeper=AllowKeeper(send),
                           registry=StubRegistry())
        ctx = ScanContext(scan_id=scan_id, target="http://t/", store=store,
                          keeper=deps.keeper, registry=deps.registry)
        ctx.sitemaps[scan_id] = SiteMap(target_id="http://t/", entries=[])
        await DetectHandler(deps, crawl=CrawlHandler(deps)).handle(
            ctx, PhaseTask(scan_id=scan_id, target="http://t/",
                           phase=ScanPhase.DETECT))
        assert send.urls() == []
        assert ctx.candidates[scan_id] == []
    finally:
        await store.__aexit__(None, None, None)


@pytest.mark.parametrize("result,expected", [
    ("confirmed", "verified"),
    ("refuted", "false_positive"),
    ("inconclusive", "candidate"),
])
async def test_verify_maps_verdict_status(tmp_path, result, expected):
    """verdict.result → finding 状态机映射（verified/false_positive/candidate）。"""
    store = EvidenceSpyStore(SqliteStore(tmp_path / "verify.db"))
    await store.real.__aenter__()
    try:
        send = ScriptedSend()
        scan_id = (await store.create_scan("http://t/", [])).id
        deps = HandlerDeps(store=store, keeper=AllowKeeper(send),
                           registry=StubRegistry(
                               StubVerifier(result, "时间盲注重放 2/2 命中")))
        ctx = ScanContext(scan_id=scan_id, target="http://t/", store=store,
                          keeper=deps.keeper, registry=deps.registry)
        cand = CandidateFinding(
            id=f"{scan_id}:f1", check_id="xss-reflected", entry_id=f"{scan_id}:e1",
            evidence_id=f"{scan_id}:ev1", matched_signal="echo",
            confidence="medium")
        ctx.candidates[scan_id] = [cand]
        await VerifyHandler(deps, crawl=CrawlHandler(deps)).handle(
            ctx, PhaseTask(scan_id=scan_id, target="http://t/",
                           phase=ScanPhase.VERIFY))
        f = (await store.get_findings(scan_id))[0]
        assert f.status == expected
        assert (f.severity, f.cwe) == ("high", "CWE-79")
        # verdict 证据 ：v1 —— 外键同指 finding，自身键 {cand.id}:v1；
        # note 原文进 response_snippet，poc 记录判定
        assert [(fid, ev.id) for fid, ev in store.saved] == [
            (f"{scan_id}:f1", f"{scan_id}:f1:v1")]
        ev = store.saved[0][1]
        assert ev.response_snippet == "时间盲注重放 2/2 命中"
        assert ev.poc_steps == [f"verdict={result}"]
        assert ev.http_trace_ids == []
    finally:
        await store.real.__aexit__(None, None, None)


async def test_verify_without_note_writes_no_v1_evidence(tmp_path):
    """verdict.note 缺席：不落 ：v1 证据行（沿管线语义）。"""
    store = EvidenceSpyStore(SqliteStore(tmp_path / "verify2.db"))
    await store.real.__aenter__()
    try:
        send = ScriptedSend()
        scan_id = (await store.create_scan("http://t/", [])).id
        deps = HandlerDeps(store=store, keeper=AllowKeeper(send),
                           registry=StubRegistry(StubVerifier("confirmed", None)))
        ctx = ScanContext(scan_id=scan_id, target="http://t/", store=store,
                          keeper=deps.keeper, registry=deps.registry)
        ctx.candidates[scan_id] = [CandidateFinding(
            id=f"{scan_id}:f1", check_id="xss-reflected",
            entry_id=f"{scan_id}:e1", evidence_id=f"{scan_id}:ev1",
            matched_signal="echo", confidence="medium")]
        await VerifyHandler(deps, crawl=CrawlHandler(deps)).handle(
            ctx, PhaseTask(scan_id=scan_id, target="http://t/",
                           phase=ScanPhase.VERIFY))
        assert (await store.get_findings(scan_id))[0].status == "verified"
        assert store.saved == []  # note 缺席：零证据写入
    finally:
        await store.real.__aexit__(None, None, None)
