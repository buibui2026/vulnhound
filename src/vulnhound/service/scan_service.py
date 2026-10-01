"""ScanService：用例薄编排。业务分支留在这里的只有异常传播与视图组装。"""

from vulnhound.contracts.authz import ApprovalDecision
from vulnhound.contracts.errors import ScanNotFound
from vulnhound.contracts.protocols import GateKeeper, Store
from vulnhound.contracts.rows import ScanRow
from vulnhound.contracts.service_io import (
    ApprovalView,
    ScanRef,
    ScanSnapshot,
    StartScanRequest,
    TraceView,
)


class ScanService:
    def __init__(self, store: Store, runner):  # runner: ScanRunner（避免循环导入用鸭子类型）
        self._store = store
        self._runner = runner

    async def start_scan(self, req: StartScanRequest) -> ScanRef:
        row: ScanRow = await self._runner.submit(req)
        return ScanRef(scan_id=row.id, state=row.state)

    async def approve(self, scan_id: str, decision: ApprovalDecision) -> ScanRef:
        row = await self._runner.approve(scan_id, decision)
        return ScanRef(scan_id=row.id, state=row.state)

    async def get_scan(self, scan_id: str) -> ScanSnapshot:
        row = await self._store.get_scan(scan_id)
        return ScanSnapshot(
            scan_id=row.id, target=row.target_id, state=row.state, phase=row.phase,
            findings_summary={}, progress={},
        )

    async def get_approval(self, scan_id: str) -> ApprovalView:
        req = await self._store.get_approval_request(scan_id)  # 无则 ScanNotFound
        return ApprovalView(request=req)

    async def get_trace(self, scan_id: str, finding_id: str | None = None) -> TraceView:
        if finding_id is not None:
            chain = await self._store.get_finding_chain(finding_id)
            return TraceView(
                scan_id=chain.finding.scan_id, events=[], http_traces=chain.http_traces,
                agent_traces=[],
            )
        return await self._store.get_trace_timeline(scan_id)
