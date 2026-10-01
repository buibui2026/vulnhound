"""evidence 取证链回归：detect/verify 落库外键必须指向 Finding.id。

save_evidence 首参是 evidence.finding_id 外键——曾误传 cand.evidence_id，
get_finding_chain(Finding.id) 永远查不到证据（报告证据列为空的根因）。
本测试从读侧钉死完整链：finding → evidence（含 verdict :v1 行）→ http_trace。
"""

from datetime import UTC, datetime

from tests.engine.helpers import ScriptedSend, resp
from vulnhound.contracts.authz import GuardDecision, OutboundRequest
from vulnhound.contracts.engine import (
    CandidateFinding,
    Entry,
    Param,
    SiteMap,
    Verdict,
)
from vulnhound.contracts.rows import HttpTraceRow
from vulnhound.contracts.state import ScanPhase
from vulnhound.contracts.vulndb import CheckDef
from vulnhound.orchestrator.phases.base import HandlerDeps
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


class OneShotDetector:
    """对表单入口产一个候选（trace_ids 直连真实 http_trace 行）。"""

    async def detect(self, entry, baseline, engine_ctx):
        if entry.entry_type != "form":
            return []
        return [CandidateFinding(
            id=f"{engine_ctx.scan_id}:f1", check_id="xss-reflected",
            entry_id=entry.id, evidence_id=f"{engine_ctx.scan_id}:f1:ev0",
            matched_signal="echo", confidence="medium",
            trigger_request=OutboundRequest(
                url=entry.url, method="POST", initiator="detector",
                scan_id=engine_ctx.scan_id),
            trace_ids=[f"{engine_ctx.scan_id}:tr1", f"{engine_ctx.scan_id}:tr2"])]


class NotedVerifier:
    async def verify(self, cand, engine_ctx) -> Verdict:
        return Verdict(candidate_id=cand.id, result="confirmed",
                       note="重放命中 2/2")


class StubRegistry:
    def checks(self) -> list[CheckDef]:
        return [CHECK]

    def get(self, check_id: str) -> CheckDef:
        return CHECK

    def make_detector(self, check_id: str) -> OneShotDetector:
        return OneShotDetector()

    def make_verifier(self, check_id: str) -> NotedVerifier:
        return NotedVerifier()


async def test_evidence_chain_resolves_via_finding_id(tmp_path):
    """detect+verify 走完后，取证链按 Finding.id 读得回全部证据与 trace。"""
    store = SqliteStore(tmp_path / "chain.db")
    await store.__aenter__()
    try:
        send = ScriptedSend().on("http://t/form", resp(body="<html>x</html>"))
        scan_id = (await store.create_scan("http://t/", [])).id
        # 候选引用的两条 trace 先落库（链尾 http_trace 按证据内 id 反查）
        for tid in (f"{scan_id}:tr1", f"{scan_id}:tr2"):
            await store.append_http_trace(HttpTraceRow(
                id=tid, scan_id=scan_id, method="POST", url="http://t/form",
                status=200, latency_ms=5.0, initiator="detector",
                finding_id=None, ts=datetime.now(UTC)))
        deps = HandlerDeps(store=store, keeper=AllowKeeper(send),
                           registry=StubRegistry())
        ctx = ScanContext(scan_id=scan_id, target="http://t/", store=store,
                          keeper=deps.keeper, registry=deps.registry)
        ctx.sitemaps[scan_id] = SiteMap(target_id="http://t/", entries=[
            Entry(id=f"{scan_id}:e1", url="http://t/form", method="POST",
                  entry_type="form", params=[Param(name="q", location="form")]),
        ], stats={"pages_crawled": 1})
        crawl = CrawlHandler(deps)
        task = PhaseTask(scan_id=scan_id, target="http://t/", phase=ScanPhase.DETECT)
        await DetectHandler(deps, crawl=crawl).handle(ctx, task)
        await VerifyHandler(deps, crawl=crawl).handle(
            ctx, PhaseTask(scan_id=scan_id, target="http://t/",
                           phase=ScanPhase.VERIFY))

        f = (await store.get_findings(scan_id))[0]
        chain = await store.get_finding_chain(f.id)
        # 外键指向 Finding.id：证据入链（否则链上证据恒空 = 报告证据列空）
        assert chain.evidence, "evidence.finding_id 必须指向 Finding.id"
        ids = [ev.id for ev in chain.evidence]
        assert any(i.endswith(":v1") for i in ids), "verdict :v1 证据必须入链"
        ev0 = next(ev for ev in chain.evidence if not ev.id.endswith(":v1"))
        assert ev0.request_snippet == "POST http://t/form"
        assert ev0.http_trace_ids == [f"{scan_id}:tr1", f"{scan_id}:tr2"]
        # 链尾：证据引用的 trace 行按 id 反查回填
        assert {t.id for t in chain.http_traces} == {f"{scan_id}:tr1",
                                                     f"{scan_id}:tr2"}
    finally:
        await store.__aexit__(None, None, None)
