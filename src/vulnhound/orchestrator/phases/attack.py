"""ATTACK：verified 候选的 LLM 自适应深挖（反馈驱动 payload）。agents 系领地。

与引擎静态 payload 的分工：引擎 DETECT 地毯式找信号（便宜、可复现）；
Attack Agent 只对"有信号的入口"干活——看基线与命中信号后自行决定补什么
payload、打几发、何时收手（预算纪律在 attack.yaml）。结论经 submit_exploit
落库（confirmed/false_positive + 证明请求/响应证据行），未深挖的 verified
仍由 TRIAGE 兜底研判。

挂载方式：不占 phase 槽位——由 VERIFY handler 在确定性验证完成后调用
（pipeline 装配层注入，llm 缺席时静默跳过，管线行为不变）。
"""
from collections.abc import Awaitable, Callable

from vulnhound.contracts.agent_io import AttackOutput, AttackTask
from vulnhound.contracts.engine import BaselineResponse
from vulnhound.contracts.results import Finding
from vulnhound.engine.baseline import fetch_baseline
from vulnhound.orchestrator.phases.agent_support import (
    agent_session,
    resolved_roles,
)
from vulnhound.orchestrator.phases.base import HandlerDeps
from vulnhound.orchestrator.scan_context import ScanContext
from vulnhound.orchestrator.scheduler import PhaseTask

AttackCall = Callable[[ScanContext, PhaseTask, list[Finding]], Awaitable[None]]


class AttackAgentRunner:
    """verify 后对 verified findings 逐个跑 Attack Agent（LLM 自适应深挖）。"""

    def __init__(self, deps: HandlerDeps):
        self._deps = deps

    async def __call__(self, ctx: ScanContext, task: PhaseTask,
                       verified: list[Finding]) -> None:
        if self._deps.llm is None or not verified:
            return  # 无 LLM / 无候选 → 静默跳过（降级语义：管线照旧走 TRIAGE）
        sitemap = ctx.sitemaps.get(task.scan_id)
        entries = {e.id: e for e in sitemap.entries} if sitemap else {}
        send = ctx.send_for(task.scan_id)
        session = agent_session(ctx, self._deps, task.scan_id)
        signals = {c.id: c for c in ctx.candidates.get(task.scan_id, [])}
        for f in verified:
            entry = entries.get(f.entry_id)
            baseline = (await fetch_baseline(entry, send, scan_id=task.scan_id)
                        if entry is not None else BaselineResponse(
                            status=0, elapsed_ms=0.0, body_digest="",
                            body_snippet=""))
            timeline = await ctx.store.get_trace_timeline(
                task.scan_id, finding_id=f.id)
            digest = "; ".join(
                f"{t.method} {t.status} {t.latency_ms or 0:.0f}ms"
                for t in timeline.http_traces) or "无 trace"
            matched = getattr(signals.get(f.id), "matched_signal", "") or ""
            result = await session.run(
                resolved_roles(self._deps)["attack"], AttackTask(
                    scan_id=task.scan_id, finding=f, check_id=f.check_id,
                    baseline=baseline, matched_signal=matched,
                    trace_digest=digest,
                    entry_url=entry.url if entry else "",
                    entry_method=entry.method if entry else "GET",
                    entry_params=[p.model_dump() for p in entry.params] if entry else [],
                    authorized_checks=[c.id for c in self._deps.registry.checks()] if self._deps.registry else [],
                ), AttackOutput)
            # 降级（预算熔断/输出不合规）时不改 finding 状态：留给 TRIAGE 兜底
            _ = result
