"""ScanService：用例薄编排。业务分支留在这里的只有异常传播与视图组装。"""

from collections import Counter

from vulnhound.contracts.authz import ApprovalDecision
from vulnhound.contracts.protocols import Store
from vulnhound.contracts.rows import ScanRow
from vulnhound.contracts.service_io import (
    ApprovalView,
    FindingChain,
    RetestRequest,
    ScanRef,
    ScanSnapshot,
    StartScanRequest,
    TraceView,
)
from vulnhound.contracts.errors import IllegalTransition
from vulnhound.contracts.state import ScanState
from vulnhound.orchestrator.runner import ScanRunner


class ScanService:
    def __init__(self, store: Store, runner: ScanRunner):
        self._store = store
        self._runner = runner

    # —— 生命周期用例 ——

    async def start_scan(self, req: StartScanRequest) -> ScanRef:
        row: ScanRow = await self._runner.submit(req)
        return ScanRef(scan_id=row.id, state=row.state)

    async def approve(self, scan_id: str, decision: ApprovalDecision) -> ScanRef:
        row = await self._runner.approve(scan_id, decision)
        return ScanRef(scan_id=row.id, state=row.state)

    async def pause(self, scan_id: str) -> ScanSnapshot:
        return await self._snapshot(await self._runner.pause(scan_id))

    async def resume(self, scan_id: str) -> ScanSnapshot:
        return await self._snapshot(await self._runner.resume(scan_id))

    async def cancel(self, scan_id: str) -> ScanSnapshot:
        return await self._snapshot(await self._runner.cancel(scan_id))

    async def retry(self, scan_id: str) -> ScanSnapshot:
        return await self._snapshot(await self._runner.retry(scan_id))

    async def retest(self, scan_id: str, req: "RetestRequest | None" = None) -> ScanRef:
        """定向复测：finding_ids 优先反查 entry/check；三类都空=全量重跑。"""
        entry_ids: list[str] | None = None
        check_ids: list[str] | None = None
        if req is not None and (req.finding_ids or req.entry_ids or req.check_ids):
            entry_ids = list(req.entry_ids)
            check_ids = list(req.check_ids)
            if req.finding_ids:
                known = {f.id: f for f in await self._store.get_findings(scan_id)}
                for fid in req.finding_ids:
                    f = known.get(fid)
                    if f is None:
                        from vulnhound.contracts.errors import ScanNotFound
                        raise ScanNotFound(f"finding {fid} 不属于扫描 {scan_id}")
                    entry_ids.append(f.entry_id)
                    check_ids.append(f.check_id)
        row = await self._runner.retest(
            scan_id, entry_ids=entry_ids, check_ids=check_ids)
        return ScanRef(scan_id=row.id, state=row.state)

    # —— 查询用例 ——

    async def delete_scan(self, scan_id: str) -> None:
        """删除终态扫描及其全部衍生物（findings/evidence/trace/events）。
        非终态（running/retesting 等）抛 IllegalTransition——先取消再删。"""
        row = await self._store.get_scan(scan_id)  # 不存在 → ScanNotFound
        if row.state not in (ScanState.COMPLETED, ScanState.FAILED,
                             ScanState.REJECTED, ScanState.CANCELLED,
                             ScanState.PAUSED):  # 门控/崩溃遗留的 paused 可清理
            raise IllegalTransition(
                f"扫描 {scan_id} 处于 {row.state.value}，仅终态或暂停态可删除")
        await self._store.delete_scan(scan_id)

    async def get_scan(self, scan_id: str) -> ScanSnapshot:
        return await self._snapshot(await self._store.get_scan(scan_id))

    async def list_scans(self, states: list[ScanState] | None = None) -> list[ScanSnapshot]:
        rows = await self._store.list_scans(states)
        return [await self._snapshot(r) for r in rows]

    async def get_approval(self, scan_id: str) -> ApprovalView:
        req = await self._store.get_approval_request(scan_id)  # 无则 ScanNotFound
        return ApprovalView(request=req)

    async def get_trace(self, scan_id: str) -> TraceView:
        return await self._store.get_trace_timeline(scan_id)

    async def get_finding_chain(self, finding_id: str) -> FindingChain:
        return await self._store.get_finding_chain(finding_id)

    # —— 视图组装 ——

    async def _snapshot(self, row: ScanRow) -> ScanSnapshot:
        findings = await self._store.get_findings(row.id)
        timeline = await self._store.get_trace_timeline(row.id)
        phases_done = sum(
            1 for e in timeline.events
            if e.from_state is ScanState.RUNNING and e.to_state is ScanState.RUNNING
        )
        return ScanSnapshot(
            scan_id=row.id, target=row.target_id, state=row.state, phase=row.phase,
            findings_summary=dict(Counter(f.status for f in findings)),
            progress={
                "requests_sent": len(timeline.http_traces),
                "phases_done": phases_done,
            },
            created_at=row.created_at.isoformat(),
            updated_at=row.updated_at.isoformat(),
        )
