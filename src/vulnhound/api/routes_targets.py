"""目标登记路由（spec §4 #2/3）：GET /targets 派生清单 + POST /targets/probe 预检。

派生口径：目标 = 扫描出现过的 target ∪ 授权清单 pattern 的 origin
（无独立 targets 写入口——登记随扫描/授权动作发生）。
probe 为面板「先测连接、后授权」流程的访客 GET：授权尚未建立即无清单可查，
故不走 matcher 拒绝路径，但严格遵守不变量 D（先落 http_trace 再发包）与
门卫出站纪律（独占 client、jar 清空隔离、回填 status/latency）。
"""

import time
from datetime import UTC, datetime
from fnmatch import fnmatchcase

import httpx
from fastapi import APIRouter, Request
from pydantic import BaseModel, field_validator

from vulnhound.contracts.authz import AuthorizationRecord
from vulnhound.contracts.rows import HttpTraceRow
from vulnhound.contracts.state import ScanState

router = APIRouter(prefix="/targets", tags=["targets"])


class TargetView(BaseModel):
    """GET /targets 条目：连接状态来自该目标最近一次扫描的结局。"""

    url: str
    connection_status: str  # connected / error / unknown
    auth_status: str  # authorized / expired / unauthorized
    expires_at: datetime | None = None


class ProbeRequest(BaseModel):
    """POST /targets/probe 请求体。"""

    url: str

    @field_validator("url")
    @classmethod
    def _http_scheme(cls, v: str) -> str:
        from urllib.parse import urlsplit

        if urlsplit(v).scheme not in ("http", "https"):
            raise ValueError("仅支持 http/https URL")
        return v


class ProbeResult(BaseModel):
    """连通性预检结论；不可达时 status=0、server 为空。"""

    reachable: bool
    status: int = 0
    latency_ms: float = 0.0
    server: str = ""


@router.get("", response_model=list[TargetView])
async def list_targets(request: Request) -> list[TargetView]:
    """目标清单：scans（最近状态）+ authorizations（授权态/有效期）派生。"""
    scans = await request.app.state.scan_service.list_scans()  # 按 created_at 序
    authz = await request.app.state.auth_service.list_()

    latest: dict[str, ScanState] = {}  # 后见者覆盖 = 最近一次扫描
    for snap in scans:
        latest[_key(snap.target)] = snap.state

    views = {key: _view(_display(key), state, authz) for key, state in latest.items()}
    for rec in authz:  # 已授权、从未扫描的目标同样登记
        key = _key(rec.target_pattern.removesuffix("*"))
        if key not in views:
            views[key] = _view(_display(key), None, authz)
    return list(views.values())


@router.post("/probe", response_model=ProbeResult)
async def probe(req: ProbeRequest, request: Request) -> ProbeResult:
    """连通性预检（GET → 可达/状态/延迟/Server 指纹），trace 全程留痕。"""
    runtime = request.app.state.runtime
    trace_id = await runtime.store.append_http_trace(HttpTraceRow(
        id="", scan_id="", method="GET", url=req.url, status=None,
        latency_ms=None, initiator="panel:probe", finding_id=None,
        ts=datetime.now(UTC),
    ))
    start = time.monotonic()
    try:
        runtime.http.cookies.clear()  # jar 隔离（门卫同款语义）
        resp = await runtime.http.get(req.url, timeout=10.0)
    except httpx.HTTPError:
        elapsed = round((time.monotonic() - start) * 1000, 1)
        await runtime.store.update_http_trace(trace_id, status=None, latency_ms=elapsed)
        return ProbeResult(reachable=False, latency_ms=elapsed)
    elapsed = round((time.monotonic() - start) * 1000, 1)
    await runtime.store.update_http_trace(
        trace_id, status=resp.status_code, latency_ms=elapsed)
    return ProbeResult(reachable=True, status=resp.status_code, latency_ms=elapsed,
                       server=resp.headers.get("server", ""))


# —— 派生辅助（纯函数） ——


def _key(url: str) -> str:
    """身份归并键：host 归一（localhost≡127.0.0.1）+ 去尾斜杠 + 去默认端口。"""
    from urllib.parse import urlsplit, urlunsplit

    parts = urlsplit(url.rstrip("/"))
    host = (parts.hostname or "").lower()
    if host == "localhost":
        host = "127.0.0.1"
    port = parts.port
    if port and not ((parts.scheme == "http" and port == 80) or (parts.scheme == "https" and port == 443)):
        netloc = f"{host}:{port}"
    else:
        netloc = host
    return urlunsplit((parts.scheme, netloc, parts.path or "", parts.query, ""))


def _display(key: str) -> str:
    """展示形：恢复单一尾斜杠（与扫描 target 的常见形态一致）。"""
    return key + "/"


def _view(url: str, state: ScanState | None,
          authz: list[AuthorizationRecord]) -> TargetView:
    # 授权 pattern 可能用 localhost 或 127.0.0.1——两种形态都试
    alt = url.replace("127.0.0.1", "localhost") if "127.0.0.1" in url else url.replace("localhost", "127.0.0.1")
    hits = [r for r in authz if fnmatchcase(url, r.target_pattern) or fnmatchcase(alt, r.target_pattern)]
    if not hits:
        return TargetView(url=url, connection_status=_connection(state),
                          auth_status="unauthorized", expires_at=None)
    rec = max(hits, key=lambda r: _aware(r.expires_at))  # 最宽容判定（同 matcher）
    expired = _aware(rec.expires_at) <= datetime.now(UTC)
    return TargetView(url=url, connection_status=_connection(state),
                      auth_status="expired" if expired else "authorized",
                      expires_at=rec.expires_at)


def _connection(state: ScanState | None) -> str:
    """最近一次扫描结局 → 连接提示（实时结论以 /targets/probe 为准）。"""
    if state is ScanState.COMPLETED:
        return "connected"
    if state is ScanState.FAILED:
        return "error"
    return "unknown"


def _aware(dt: datetime) -> datetime:
    """naive 视为 UTC（与 auth.matcher 的归一规则一致）。"""
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)
