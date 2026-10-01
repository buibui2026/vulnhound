"""findings 路由：单漏洞完整取证链。"""

from fastapi import APIRouter, Request

from vulnhound.contracts.service_io import FindingChain

router = APIRouter(prefix="/findings", tags=["findings"])


@router.get("/{finding_id}/trace", response_model=FindingChain)
async def finding_chain(finding_id: str, request: Request) -> FindingChain:
    return await request.app.state.scan_service.get_finding_chain(finding_id)
