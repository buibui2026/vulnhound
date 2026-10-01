"""授权清单路由：GET/POST/DELETE（CI 预授权入口）。"""

from fastapi import APIRouter, Request

from vulnhound.contracts.authz import AuthorizationRecord

router = APIRouter(prefix="/authorizations", tags=["authorizations"])


@router.get("", response_model=list[AuthorizationRecord])
async def list_(request: Request) -> list[AuthorizationRecord]:
    return await request.app.state.auth_service.list_()


@router.post("", status_code=201)
async def create(rec: AuthorizationRecord, request: Request) -> dict[str, str]:
    await request.app.state.auth_service.save_and_replace(rec)
    return {"status": "created"}


@router.delete("/{target_pattern:path}")
async def revoke(target_pattern: str, request: Request) -> dict[str, str]:
    await request.app.state.auth_service.revoke(target_pattern)
    return {"status": "revoked"}
