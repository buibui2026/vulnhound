"""REPORT：ReportAgent 叙事 → report_hook。agents 系领地。

`_report()` 逐行搬移（仅机械替换）：钩子缺席即返回；llm=None 时 narratives
保持 None（纯模板路径，M1 行为）；ReportOutput.sections 中 scope=finding 段
映射为 narratives 传钩子（overview 段落暂不消费，M5 HTML 位）。"""
from collections.abc import Mapping

from vulnhound.contracts.agent_io import ReportOutput, ReportTask
from vulnhound.contracts.state import ScanPhase
from vulnhound.orchestrator.phases.agent_support import (
    agent_session,
    resolved_roles,
)
from vulnhound.orchestrator.phases.base import HandlerDeps
from vulnhound.orchestrator.scan_context import ScanContext
from vulnhound.orchestrator.scheduler import PhaseTask


class ReportHandler:
    phase = ScanPhase.REPORT

    def __init__(self, deps: HandlerDeps):
        self._deps = deps

    async def handle(self, ctx: ScanContext, task: PhaseTask) -> None:
        if self._deps.report_hook is None:
            return
        narratives: Mapping[str, str] | None = None
        if self._deps.llm is not None:
            findings = await ctx.store.get_findings(task.scan_id)
            interesting = [f for f in findings
                           if f.status in ("confirmed", "needs_review")]
            if interesting:
                scan = await ctx.store.get_scan(task.scan_id)
                result = await agent_session(ctx, self._deps, task.scan_id).run(
                    resolved_roles(self._deps)["report"],
                    ReportTask(scan_id=task.scan_id, findings=interesting,
                               target_meta={
                                   "target": scan.target_id,
                                   "requested_checks": ",".join(
                                       scan.requested_checks or [])}),
                    ReportOutput)
                out = result.output
                if isinstance(out, ReportOutput) and not result.degraded:
                    found = {s.finding_id: s.text for s in out.sections
                             if s.scope == "finding" and s.finding_id}
                    if found:
                        narratives = found  # overview 段落暂不消费（M5 HTML 位）
        await self._deps.report_hook(task.scan_id, narratives)
