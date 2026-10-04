"""DETECT：sitemap × 授权检测项 → 候选/证据/finding 落库。engine 系领地。

`_detect()` 逐行搬移（仅机械替换）：login 入口排除（会话自举口不当攻击面，
M3）、applies 过滤、ANALYZE 判不可测入口跳过、evidence.http_trace_ids 与候选
trace 直连。候选集写 ctx.candidates（scan 级缓存，VERIFY 消费）。"""
from typing import cast

from vulnhound.contracts.agent_io import ReconOutput
from vulnhound.contracts.results import Evidence, Finding
from vulnhound.contracts.state import ScanPhase
from vulnhound.engine.baseline import fetch_baseline
from vulnhound.orchestrator.phases.base import (
    HandlerDeps,
    applies,
    authorized_checks,
)
from vulnhound.orchestrator.phases.crawl import CrawlHandler
from vulnhound.orchestrator.scan_context import ScanContext
from vulnhound.orchestrator.scheduler import PhaseTask


def _untestable(ctx: ScanContext, scan_id: str) -> set[str]:
    """ANALYZE 判不可测入口集（旧管线 _untestable；recon 缓存在 ctx）。"""
    out = cast(ReconOutput | None, ctx.recon_outputs.get(scan_id))
    if out is None:
        return set()
    return {d.entry_id for d in out.decisions if not d.testable}


class DetectHandler:
    phase = ScanPhase.DETECT

    def __init__(self, deps: HandlerDeps, *, crawl: CrawlHandler):
        self._deps = deps
        self._crawl = crawl

    async def handle(self, ctx: ScanContext, task: PhaseTask) -> None:
        sitemap = await self._crawl.sitemap_for(ctx, task)
        if sitemap is None:
            return
        send = ctx.send_for(task.scan_id)
        skip = _untestable(ctx, task.scan_id)
        candidates: list = []
        for check in await authorized_checks(ctx, task):
            if ctx.retest_checks is not None and check.id not in ctx.retest_checks:
                continue  # 定向复测：范围外检测项跳过
            detector = ctx.registry.make_detector(check.id)
            engine_ctx = ctx.engine_ctx(check, task.scan_id)
            for entry in sitemap.entries:
                if entry.id in skip or entry.entry_type == "login":
                    # login=会话自举口，不当攻击面（注入会扰乱会话，M3）
                    continue
                if ctx.retest_entries is not None and entry.id not in ctx.retest_entries:
                    continue  # 定向复测：范围外入口跳过（不发包不采基线）
                if not applies(check.applies_to, entry):
                    continue
                baseline = await fetch_baseline(
                    entry, send, scan_id=task.scan_id)
                for cand in await detector.detect(entry, baseline, engine_ctx):
                    # 首参是 evidence.finding_id 外键 → 指向 Finding(=cand.id)；
                    # 证据自身 id 保留 evidence_id（get_finding_chain 按外键取链）
                    await ctx.store.save_evidence(cand.id, Evidence(
                        id=cand.evidence_id,
                        request_snippet=f"{cand.trigger_request.method} "
                                        f"{cand.trigger_request.url}" if cand.trigger_request else "",
                        response_snippet="",
                        poc_steps=[cand.matched_signal],
                        http_trace_ids=cand.trace_ids,
                    ))
                    await ctx.store.upsert_finding(Finding(
                        id=cand.id, scan_id=task.scan_id, check_id=check.id,
                        entry_id=entry.id, severity=check.severity, cwe=check.cwe,
                        status="candidate",
                    ))
                    candidates.append(cand)
        ctx.candidates[task.scan_id] = candidates
