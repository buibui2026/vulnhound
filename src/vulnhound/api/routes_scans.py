"""scan 路由：创建/快照/审批/trace。"""

from fastapi import APIRouter, Request

from vulnhound.contracts.authz import ApprovalDecision
from vulnhound.contracts.service_io import (
    ApprovalView,
    ScanRef,
    ScanSnapshot,
    StartScanRequest,
    TraceView,
)

router = APIRouter(prefix="/scans", tags=["scans"])


@router.post("", status_code=202, response_model=ScanRef)
async def start_scan(req: StartScanRequest, request: Request) -> ScanRef:
    return await request.app.state.scan_service.start_scan(req)


@router.get("", response_model=list[ScanSnapshot])
async def list_scans(request: Request) -> list[ScanSnapshot]:
    svc = request.app.state.scan_service
    rows = await request.app.state.store.list_scans()
    return [await svc.get_scan(r.id) for r in rows]


@router.get("/{scan_id}", response_model=ScanSnapshot)
async def get_scan(scan_id: str, request: Request) -> ScanSnapshot:
    return await request.app.state.scan_service.get_scan(scan_id)


@router.get("/{scan_id}/approval", response_model=ApprovalView)
async def get_approval(scan_id: str, request: Request) -> ApprovalView:
    return await request.app.state.scan_service.get_approval(scan_id)


@router.post("/{scan_id}/approve", response_model=ScanRef)
async def approve(scan_id: str, decision: ApprovalDecision, request: Request) -> ScanRef:
    return await request.app.state.scan_service.approve(scan_id, decision)


@router.post("/{scan_id}/cancel", response_model=ScanRef)
async def cancel(scan_id: str, request: Request) -> ScanRef:
    row = await request.app.state.runner.cancel(scan_id)
    return ScanRef(scan_id=row.id, state=row.state)


@router.get("/{scan_id}/trace", response_model=TraceView)
async def get_trace(scan_id: str, request: Request,
                    finding_id: str | None = None) -> TraceView:
    return await request.app.state.scan_service.get_trace(scan_id, finding_id)
