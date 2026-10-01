"""AuthGuard：全系统唯一出站口（GateKeeper 协议实现）。

不变量 D 的实现处——send() 内部顺序硬编码：
查清单 → 校验检测项 → 限速 → **先落 http_trace** → 发包 → 回填 status/latency。
拒绝即抛 AuthorizationDenied，绝不发包。
"""

import hashlib
import time
from datetime import UTC, datetime, timedelta
from urllib.parse import urlsplit

import httpx

from vulnhound.auth.matcher import AuthorizationMatcher
from vulnhound.auth.ratelimit import TokenBucket
from vulnhound.contracts.authz import (
    ApprovalDecision,
    ApprovalRequest,
    AuthorizationRecord,
    GuardDecision,
    OutboundRequest,
    Scope,
)
from vulnhound.contracts.engine import BaselineResponse, SessionInfo
from vulnhound.contracts.errors import AuthorizationDenied, OutboundError
from vulnhound.contracts.protocols import Store
from vulnhound.contracts.rows import HttpTraceRow

_BODY_SNIPPET_LIMIT = 4096


def _origin(url: str) -> str:
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}"


class AuthGuard:
    """实现 GateKeeper 协议。store 只经协议方法访问（依赖倒置）。"""

    def __init__(
        self,
        store: Store,
        http: httpx.AsyncClient,
        *,
        ci: bool = False,
        default_rate: int = 5,
    ):
        self._store = store
        self._http = http
        self._ci = ci
        self._default_rate = default_rate
        self._matcher = AuthorizationMatcher()
        self._buckets: dict[str, TokenBucket] = {}

    # —— 判定（不发包不落 trace）——
    async def check(
        self, req: OutboundRequest, *, ci: bool | None = None
    ) -> GuardDecision:
        records = await self._store.match_authorizations(req.url)
        m = self._matcher.match(
            records, req.url, check_id=req.check_id,
            now=datetime.now(UTC), ci=self._ci if ci is None else ci,
        )
        return GuardDecision(allowed=m.allowed, deny_reason=m.deny)

    # —— 唯一出站口 ——
    async def send(
        self,
        req: OutboundRequest,
        *,
        session: SessionInfo | None = None,
        timeout: float = 30.0,
    ) -> BaselineResponse:
        records = await self._store.match_authorizations(req.url)
        m = self._matcher.match(
            records, req.url, check_id=req.check_id,
            now=datetime.now(UTC), ci=self._ci,
        )
        if not m.allowed:
            assert m.deny is not None
            raise AuthorizationDenied(m.deny.value)

        scope: Scope = m.record.scope if m.record else Scope()
        bucket = self._buckets.setdefault(
            _origin(req.url), TokenBucket(rate=scope.max_rate or self._default_rate)
        )
        await bucket.acquire()

        # 先落 trace（不变量 D：无 http_trace 记录的请求不允许发出）
        start = time.monotonic()
        trace_id = await self._store.append_http_trace(HttpTraceRow(
            id="", scan_id=req.scan_id, method=req.method, url=req.url,
            status=None, latency_ms=None, initiator=req.initiator,
            finding_id=None, ts=datetime.now(UTC),
        ))
        try:
            resp = await self._http.request(
                req.method, req.url,
                headers=(session.headers if session else None),
                cookies=(session.cookies if session else None),
                timeout=timeout,
            )
        except httpx.HTTPError as e:
            raise OutboundError(str(e)) from e
        elapsed_ms = (time.monotonic() - start) * 1000
        await self._store.update_http_trace(
            trace_id, status=resp.status_code, latency_ms=elapsed_ms
        )

        subset = {
            k: v for k, v in resp.headers.items()
            if k.lower() in ("content-type", "content-length", "server")
        }
        body = resp.text
        return BaselineResponse(
            status=resp.status_code,
            elapsed_ms=elapsed_ms,
            body_digest=hashlib.sha256(body.encode()).hexdigest()[:16],
            body_snippet=body[:_BODY_SNIPPET_LIMIT],
            headers=subset,
        )

    # —— 审批（M0：记录写入；审批单展示在 service/api 层）——
    async def request_approval(self, req: ApprovalRequest) -> ApprovalRequest:
        return req

    async def record_approval(
        self, decision: ApprovalDecision, req: ApprovalRequest
    ) -> AuthorizationRecord:
        rec = AuthorizationRecord(
            target_pattern=req.target.rstrip("/") + "/*",
            scope=req.scope,
            allowed_check_ids=decision.approved_check_ids,
            expires_at=datetime.now(UTC) + timedelta(days=decision.ttl_days),
            approved_by="api:approval",
        )
        await self._store.save_authorization(rec)
        return rec
