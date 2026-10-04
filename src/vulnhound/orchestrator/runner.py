"""ScanRunner：状态操作与审批回路（迁移全经 store.transition_scan，不变量 B）。

后台任务模型：start/approve 只推进到 authorized 并入队 TargetScheduler，
进度轮询 ``GET /scans/{id}``；pause/cancel 在 phase 边界协作生效，
resume/retry 从 scan.phase 断点续跑。
"""

from vulnhound.contracts.authz import (
    ApprovalDecision,
    ApprovalRequest,
    OutboundRequest,
    Scope,
)
from vulnhound.contracts.protocols import GateKeeper, Store
from vulnhound.contracts.rows import ScanRow
from vulnhound.contracts.service_io import StartScanRequest
from vulnhound.contracts.state import ScanEvent, ScanPhase
from vulnhound.orchestrator.executors import target_root
from vulnhound.orchestrator.scheduler import TargetScheduler

_PROBE_CHECK_CATALOG = ["sensitive-files"]  # 审批单展示的检测项目录（vulndb 目录的前身）


class ScanRunner:
    def __init__(self, store: Store, keeper: GateKeeper, scheduler: TargetScheduler,
                 check_catalog: list[str] | None = None):
        self._store = store
        self._keeper = keeper
        self.scheduler = scheduler
        self._check_catalog = check_catalog  # None=vulndb 未接线时回退硬编码目录

    # —— 提交与审批 ——

    async def submit(self, req: StartScanRequest) -> ScanRow:
        """多目标扇出：每 target 一个 scan（GET /scans 即多目标总览）；
        返回首个为代表（响应契约单 scan_id）。并发上限由调度器统一管。"""
        first: ScanRow | None = None
        for target in req.targets:
            row = await self._submit_one(target, req)
            if first is None:
                first = row
        assert first is not None  # targets 至少 1（契约保证）
        return first

    async def _submit_one(self, target: str, req: StartScanRequest) -> ScanRow:
        row = await self._store.create_scan(
            target, requested_checks=req.checks or [],
            agent_gate=req.agent_gate)
        decision = await self._keeper.check(OutboundRequest(
            url=target_root(target), method="GET", initiator="probe", scan_id=row.id,
        ), ci=req.ci or None)
        if decision.allowed:
            row = await self._store.transition_scan(
                row.id, ScanEvent.AUTHORIZE, trigger="runner", reason="清单内直通")
            self.scheduler.submit(row.id)
            return row
        if decision.deny_reason is not None and decision.deny_reason.value == "ci_mode":
            await self._store.transition_scan(
                row.id, ScanEvent.SUBMIT, trigger="runner", reason="ci 提交")
            return await self._store.transition_scan(
                row.id, ScanEvent.REJECT, trigger="runner", reason="ci fail-closed")
        # 未命中/过期/检测项未批准 → human-in-loop
        approval = ApprovalRequest(
            target=target_root(target), scope=Scope(),
            requested_check_ids=req.checks or self._check_catalog or _PROBE_CHECK_CATALOG,
            expires_options=[7, 30, 90],
        )
        await self._store.save_approval_request(row.id, approval)
        return await self._store.transition_scan(
            row.id, ScanEvent.SUBMIT, trigger="runner", reason="查清单未命中")

    async def approve(self, scan_id: str, decision: ApprovalDecision) -> ScanRow:
        approval = await self._store.get_approval_request(scan_id)
        if not decision.approved:
            return await self._store.transition_scan(
                scan_id, ScanEvent.REJECT, trigger="api", reason="人工拒绝")
        await self._keeper.record_approval(decision, approval)
        row = await self._store.transition_scan(
            scan_id, ScanEvent.APPROVE, trigger="api", reason="人工批准")
        self.scheduler.submit(row.id)
        return row

    # —— 控制操作（合法性由契约迁移表裁决，非法组合抛 IllegalTransition）——

    async def pause(self, scan_id: str) -> ScanRow:
        return await self.scheduler.request_pause(scan_id)

    async def resume(self, scan_id: str) -> ScanRow:
        row = await self._store.transition_scan(
            scan_id, ScanEvent.RESUME, trigger="api")
        self.scheduler.submit(scan_id)  # 从 scan.phase 断点续跑
        return row

    async def cancel(self, scan_id: str) -> ScanRow:
        return await self.scheduler.request_cancel(scan_id)

    async def retry(self, scan_id: str) -> ScanRow:
        row = await self._store.transition_scan(
            scan_id, ScanEvent.RETRY, trigger="api")
        self.scheduler.submit(scan_id)  # 断点 = failed 时保留的 phase
        return row

    async def retest(self, scan_id: str, *,
                     entry_ids: list[str] | None = None,
                     check_ids: list[str] | None = None) -> ScanRow:
        row = await self._store.transition_scan(
            scan_id, ScanEvent.RETEST, trigger="api", phase=ScanPhase.RECON)
        # 定向复测过滤：None=全量重跑；DETECT 按此收敛入口/检测项范围
        executor = getattr(self.scheduler, "_executor", None)
        if executor is not None and (entry_ids or check_ids):
            executor.set_retest_filter(scan_id, entry_ids, check_ids)
        self.scheduler.submit(scan_id, retest=True)  # 复测重跑 pipeline（可过滤）
        return row
