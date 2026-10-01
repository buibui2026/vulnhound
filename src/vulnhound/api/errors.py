"""领域异常 → HTTP 状态码映射（与 docs/contracts/04 §3 一致）。"""

from fastapi import HTTPException

from vulnhound.contracts.errors import (
    AuthorizationDenied,
    IllegalTransition,
    PluginError,
    ScanNotFound,
    TargetUnreachable,
)

STATUS_MAP: dict[type[Exception], int] = {
    AuthorizationDenied: 403,
    ScanNotFound: 404,
    IllegalTransition: 409,
    TargetUnreachable: 502,
    PluginError: 422,
}


def to_http(exc: Exception) -> HTTPException:
    status = STATUS_MAP.get(type(exc), 500)
    detail = str(exc) or type(exc).__name__
    return HTTPException(status_code=status, detail=detail)
