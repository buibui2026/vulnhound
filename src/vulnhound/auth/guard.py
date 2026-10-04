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
    DenyReason,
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



_SENSITIVE_KEYS = ("password", "passwd", "token", "secret", "api_key", "apikey")


def _redact_secrets(body: str | None) -> str | None:
    """trace 落库前脱敏：凭据类字段值替换为 ***（凭据绝不入库不变量）。"""
    if not body:
        return body
    from urllib.parse import parse_qsl, urlencode

    try:
        pairs = parse_qsl(body, keep_blank_values=True)
    except ValueError:
        return body[:64]  # 非 urlencoded：只留摘要
    if not pairs:
        return body
    return urlencode([(k, "***" if any(sk in k.lower() for sk in _SENSITIVE_KEYS)
                       else v) for k, v in pairs])


class AuthGuard:
    """实现 GateKeeper 协议。store 只经协议方法访问（依赖倒置）。

    接管的 http client 必须为本守卫独占（唯一出站口语义）。httpx 的
    client 级 cookie jar 会把每个响应的 Set-Cookie 自动回发后续请求——
    共享 client 下即跨 scan/目标串扰（且与显式 SessionInfo 注入互相
    打架：probe 拿到的 cookie 会让登录页不再下发新会话）。send() 每次
    出站前清空 jar 隔离之；响应 Set-Cookie 只经 BaselineResponse.
    set_cookies 显式暴露。
    """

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

    async def _match(self, url: str) -> list[AuthorizationRecord]:
        """清单读取失败视为空清单（fail-closed：读不到 = 无授权）。"""
        try:
            return await self._store.match_authorizations(url)
        except Exception:  # noqa: BLE001 -- 任何读取故障都必须收敛为"未授权"
            return []

    def _bucket_for(self, url: str, scope: Scope) -> TokenBucket:
        return self._buckets.setdefault(
            _origin(url), TokenBucket(rate=scope.max_rate or self._default_rate)
        )

    # —— 判定（不发包不落 trace）——
    async def check(
        self, req: OutboundRequest, *, ci: bool | None = None
    ) -> GuardDecision:
        records = await self._match(req.url)
        m = self._matcher.match(
            records, req.url, check_id=req.check_id,
            now=datetime.now(UTC), ci=self._ci if ci is None else ci,
        )
        if not m.allowed:
            return GuardDecision(allowed=False, deny_reason=m.deny)
        scope = m.record.scope if m.record else Scope()
        bucket = self._bucket_for(req.url, scope)
        wait_ms = bucket.retry_after_ms()
        if wait_ms > 0:  # 授权已过但需限速等待：报告等待时长，由调用方决策
            return GuardDecision(
                allowed=False,
                deny_reason=DenyReason.RATE_LIMITED,
                retry_after_ms=wait_ms,
            )
        return GuardDecision(allowed=True)

    # —— 唯一出站口 ——
    async def send(
        self,
        req: OutboundRequest,
        *,
        session: SessionInfo | None = None,
        timeout: float = 30.0,
    ) -> BaselineResponse:
        records = await self._match(req.url)
        m = self._matcher.match(
            records, req.url, check_id=req.check_id,
            now=datetime.now(UTC), ci=self._ci,
        )
        if not m.allowed:
            assert m.deny is not None
            raise AuthorizationDenied(m.deny.value)

        scope: Scope = m.record.scope if m.record else Scope()
        bucket = self._bucket_for(req.url, scope)
        await bucket.acquire()

        # 先落 trace（不变量 D：无 http_trace 记录的请求不允许发出）
        start = time.monotonic()
        trace_id = await self._store.append_http_trace(HttpTraceRow(
            id="", scan_id=req.scan_id, method=req.method, url=req.url,
            status=None, latency_ms=None, initiator=req.initiator,
            body=_redact_secrets(req.body), finding_id=None, ts=datetime.now(UTC),
        ))
        try:
            self._http.cookies.clear()  # jar 隔离：本轮出站不带历史 Set-Cookie（见类 docstring）
            resp = await self._http.request(
                req.method, req.url,
                headers=self._merged_headers(req, session),
                content=req.body,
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
            if k.lower() in ("content-type", "content-length", "server", "location")
        }
        body = resp.text
        return BaselineResponse(
            status=resp.status_code,
            elapsed_ms=elapsed_ms,
            body_digest=hashlib.sha256(body.encode()).hexdigest()[:16],
            body_snippet=body[:_BODY_SNIPPET_LIMIT],
            headers=subset,
            trace_id=trace_id,
            set_cookies=dict(resp.cookies),
        )

    @staticmethod
    def _merged_headers(
        req: OutboundRequest, session: SessionInfo | None
    ) -> dict[str, str]:
        """会话 cookie/头 ← 请求级头 ← content_type：后写者优先（不重复设 Cookie）。

        会话 cookie 走头而不走 httpx 的 per-request cookies 参数——
        该参数已弃用且语义含糊（共享 client 下持久化行为不可预期）。
        """
        headers: dict[str, str] = dict(session.headers) if session else {}
        if session and session.cookies:
            headers.setdefault(
                "Cookie", "; ".join(f"{k}={v}" for k, v in session.cookies.items())
            )
        headers.update(req.headers)
        if req.content_type and not any(
            k.lower() == "content-type" for k in headers
        ):
            headers["Content-Type"] = req.content_type
        return headers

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
