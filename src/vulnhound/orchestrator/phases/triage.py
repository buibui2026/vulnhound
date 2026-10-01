"""TRIAGE：TriageAgent 研判 verified → 终态。agents 系领地。

`_triage()` 逐行搬移（仅机械替换）：llm=None 全降级 needs_review（M1 文案
原样）；真实判定经 submit_triage 落库（triage_reason 可审计）；LLM 降级时
needs_review + 具体原因。sitemap 只读缓存（断点恢复后失配即空对照）。"""
from vulnhound.contracts.agent_io import TriageOutput, TriageTask
from vulnhound.contracts.engine import BaselineResponse
from vulnhound.contracts.state import ScanPhase
from vulnhound.engine.baseline import fetch_baseline
from vulnhound.orchestrator.phases.agent_support import (
    agent_session,
    resolved_roles,
    submit_triage,
)
from vulnhound.orchestrator.phases.base import HandlerDeps
from vulnhound.orchestrator.scan_context import ScanContext
from vulnhound.orchestrator.scheduler import PhaseTask


class TriageHandler:
    phase = ScanPhase.TRIAGE

    def __init__(self, deps: HandlerDeps):
        self._deps = deps

    async def handle(self, ctx: ScanContext, task: PhaseTask) -> None:
        verified = await ctx.store.get_findings(task.scan_id, statuses=["verified"])
        if self._deps.llm is None:
            # M1 降级研判：无 LLM → verified 全部 needs_review（文案保持不变）
            for f in verified:
                await ctx.store.upsert_finding(f.model_copy(update={
                    "status": "needs_review",
                    "triage_reason": "LLM 未配置：M1 降级研判",
                }))
            return
        sitemap = ctx.sitemaps.get(task.scan_id)
        entries = {e.id: e for e in sitemap.entries} if sitemap else {}
        send = ctx.send_for(task.scan_id)
        session = agent_session(ctx, self._deps, task.scan_id)
        for f in verified:
            baseline = (await fetch_baseline(entries[f.entry_id], send,
                                             scan_id=task.scan_id)
                        if f.entry_id in entries else BaselineResponse(
                            status=0, elapsed_ms=0.0, body_digest="",
                            body_snippet=""))
            timeline = await ctx.store.get_trace_timeline(
                task.scan_id, finding_id=f.id)
            digest = "; ".join(
                f"{t.method} {t.status} {t.latency_ms or 0:.0f}ms"
                for t in timeline.http_traces) or "无 trace"
            result = await session.run(
                resolved_roles(self._deps)["triage"], TriageTask(
                    scan_id=task.scan_id, finding=f, baseline=baseline,
                    trace_digest=digest), TriageOutput)
            out = result.output
            if isinstance(out, TriageOutput) and not result.degraded:
                await submit_triage(ctx, f.id, out.verdict, out.reason)
            else:
                await ctx.store.upsert_finding(f.model_copy(update={
                    "status": "needs_review",
                    "triage_reason": f"LLM 降级：{result.reason or '研判不可用'}",
                }))
