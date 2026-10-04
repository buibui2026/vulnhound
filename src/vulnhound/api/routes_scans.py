"""scan 路由：创建/快照/生命周期操作/审批/trace。"""

from fastapi import APIRouter, Request
from fastapi.responses import FileResponse

from vulnhound.contracts.authz import ApprovalDecision
from vulnhound.contracts.protocols import Store
from vulnhound.contracts.results import Finding
from vulnhound.contracts.service_io import (
    ApprovalView,
    RetestRequest,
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
    return await request.app.state.scan_service.list_scans()


@router.get("/{scan_id}", response_model=ScanSnapshot)
async def get_scan(scan_id: str, request: Request) -> ScanSnapshot:
    return await request.app.state.scan_service.get_scan(scan_id)


@router.get("/{scan_id}/approval", response_model=ApprovalView)
async def get_approval(scan_id: str, request: Request) -> ApprovalView:
    return await request.app.state.scan_service.get_approval(scan_id)


@router.post("/{scan_id}/approve", response_model=ScanRef)
async def approve(scan_id: str, decision: ApprovalDecision, request: Request) -> ScanRef:
    return await request.app.state.scan_service.approve(scan_id, decision)


@router.post("/{scan_id}/pause", response_model=ScanSnapshot)
async def pause(scan_id: str, request: Request) -> ScanSnapshot:
    return await request.app.state.scan_service.pause(scan_id)


@router.post("/{scan_id}/resume", response_model=ScanSnapshot)
async def resume(scan_id: str, request: Request) -> ScanSnapshot:
    return await request.app.state.scan_service.resume(scan_id)


@router.post("/{scan_id}/cancel", response_model=ScanSnapshot)
async def cancel(scan_id: str, request: Request) -> ScanSnapshot:
    return await request.app.state.scan_service.cancel(scan_id)


@router.post("/{scan_id}/retry", response_model=ScanSnapshot)
async def retry(scan_id: str, request: Request) -> ScanSnapshot:
    return await request.app.state.scan_service.retry(scan_id)


@router.delete("/{scan_id}", status_code=204)
async def delete_scan(scan_id: str, request: Request) -> None:
    """删除终态扫描（级联 findings/evidence/trace/events）；非终态 409。"""
    await request.app.state.scan_service.delete_scan(scan_id)


@router.post("/{scan_id}/retest", status_code=202, response_model=ScanRef)
async def retest(scan_id: str, request: Request,
                 body: RetestRequest | None = None) -> ScanRef:
    """定向复测：body 可带 finding_ids/entry_ids/check_ids；空=全量重跑。"""
    return await request.app.state.scan_service.retest(scan_id, body)


@router.get("/{scan_id}/report")
async def get_report(scan_id: str, request: Request,
                     format: str = "md") -> FileResponse:
    path = await request.app.state.runtime.report_service.render(
        scan_id, fmt=format)
    return FileResponse(path, media_type={
        "md": "text/markdown", "html": "text/html"}[format])


@router.get("/{scan_id}/findings", response_model=list[Finding])
async def list_findings(scan_id: str, request: Request) -> list[Finding]:
    """scan 的 findings 列表（面板详情页表格数据；完整取证链走 /findings/{id}/trace）。"""
    store: Store = request.app.state.runtime.store
    await store.get_scan(scan_id)  # 不存在 → ScanNotFound → 404
    return await store.get_findings(scan_id)


@router.get("/{scan_id}/trace", response_model=TraceView)
async def get_trace(scan_id: str, request: Request) -> TraceView:
    return await request.app.state.scan_service.get_trace(scan_id)
