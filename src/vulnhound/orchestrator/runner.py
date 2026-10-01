"""ScanRunner：M0 最小编排——审批回路 + probe 执行（phase=recon）。

迁移只经 store.transition_scan（内部调 next_state，不变量 B）。
审批单暂存 scans.error_ctx（JSON，M1 迁正式字段——计划裁定）。
"""

from vulnhound.contracts.authz import (
    ApprovalDecision,
    ApprovalRequest,
    OutboundRequest,
    Scope,
)
from vulnhound.contracts.errors import OutboundError
from vulnhound.contracts.protocols import GateKeeper, Store
from vulnhound.contracts.rows import ScanRow
from vulnhound.contracts.service_io import StartScanRequest
from vulnhound.contracts.state import ScanEvent, ScanPhase

_PROBE_CHECK_CATALOG = ["sensitive-files"]  # M0 审批单展示的检测项目录


def _target_root(target: str) -> str:
    return target if target.endswith("/") else target + "/"


class ScanRunner:
    def __init__(self, store: Store, keeper: GateKeeper):
        self._store = store
        self._keeper = keeper

    # —— 提交 ——
    async def submit(self, req: StartScanRequest) -> ScanRow:
        target = req.targets[0]  # M0 单目标（多目标调度 M5）
        row = await self._store.create_scan(target, requested_checks=req.checks or [])
        decision = await self._keeper.check(OutboundRequest(
            url=_target_root(target), method="GET", initiator="probe", scan_id=row.id,
        ), ci=req.ci or None)
        if decision.allowed:
            row = await self._store.transition_scan(
                row.id, ScanEvent.AUTHORIZE, trigger="runner", reason="清单内直通")
            return await self._run(row.id)
        if decision.deny_reason is not None and decision.deny_reason.value == "ci_mode":
            await self._store.transition_scan(
                row.id, ScanEvent.SUBMIT, trigger="runner", reason="ci 提交")
            return await self._store.transition_scan(
                row.id, ScanEvent.REJECT, trigger="runner", reason="ci fail-closed")
        # 未命中/过期/检测项未批准 → human-in-loop
        approval = ApprovalRequest(
            target=_target_root(target), scope=Scope(),
            requested_check_ids=req.checks or _PROBE_CHECK_CATALOG,
            expires_options=[7, 30, 90],
        )
        await self._store.save_approval_request(row.id, approval)
        return await self._store.transition_scan(
            row.id, ScanEvent.SUBMIT, trigger="runner", reason="查清单未命中")

    # —— 审批 ——
    async def approve(self, scan_id: str, decision: ApprovalDecision) -> ScanRow:
        approval = await self._store.get_approval_request(scan_id)
        if not decision.approved:
            return await self._store.transition_scan(
                scan_id, ScanEvent.REJECT, trigger="api", reason="人工拒绝")
        await self._keeper.record_approval(decision, approval)
        row = await self._store.transition_scan(
            scan_id, ScanEvent.APPROVE, trigger="api", reason="人工批准")
        return await self._run(row.id)

    # —— 执行（probe = recon phase 的最小实现）——
    async def _run(self, scan_id: str) -> ScanRow:
        row = await self._store.transition_scan(
            scan_id, ScanEvent.SCHEDULE, trigger="runner", reason=None,
            phase=ScanPhase.RECON)
        target = row.target_id
        try:
            await self._keeper.send(OutboundRequest(
                url=_target_root(target), method="GET",
                initiator="probe", scan_id=scan_id,
            ))
        except OutboundError as e:
            return await self._store.fail_scan(scan_id, str(e))
        await self._store.transition_scan(
            scan_id, ScanEvent.PHASE_DONE, trigger="runner", reason="probe done")
        return await self._store.transition_scan(
            scan_id, ScanEvent.COMPLETE, trigger="runner", reason=None)

    async def cancel(self, scan_id: str) -> ScanRow:
        return await self._store.transition_scan(
            scan_id, ScanEvent.CANCEL, trigger="api", reason=None)
