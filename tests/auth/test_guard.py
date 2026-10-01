"""AuthGuard 契约测试：唯一出站口，先落 trace 再发包（不变量 D），fail-closed。

每个用例经 _env() 创建（store + guard），必须在 finally 中 await close()——
泄漏的 aiosqlite 连接线程会跨事件循环死锁（已踩坑）。
"""

import httpx
import pytest

from vulnhound.auth.guard import AuthGuard
from vulnhound.contracts.authz import AuthorizationRecord, OutboundRequest
from vulnhound.contracts.errors import AuthorizationDenied
from vulnhound.store.store import SqliteStore


class SpyStore:
    """记录调用顺序：验证'先 trace 后发包'。"""

    def __init__(self, real: SqliteStore):
        self.real = real
        self.calls: list[str] = []

    async def append_http_trace(self, row):
        self.calls.append("trace")
        return await self.real.append_http_trace(row)

    def __getattr__(self, name):
        return getattr(self.real, name)


class Env:
    """guard + spy + 关闭回调（store 与 http client 都必须关）。"""

    def __init__(self, guard, spy, real, http):
        self.guard, self.spy, self.real, self.http = guard, spy, real, http

    async def close(self):
        await self.http.aclose()
        await self.real.__aexit__(None, None, None)


async def _env(tmp_path, handler, ci=False, rate=1000) -> Env:
    real = SqliteStore(tmp_path / "t.db")
    await real.__aenter__()
    spy = SpyStore(real)
    http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    guard = AuthGuard(spy, http, ci=ci, default_rate=rate)
    return Env(guard, spy, real, http)


async def _authorize(env: Env, pattern="http://t/*", checks="all"):
    await env.real.save_authorization(AuthorizationRecord(
        target_pattern=pattern, allowed_check_ids=checks,
        expires_at="2099-01-01T00:00:00", approved_by="api:test",
    ))


async def test_send_order_trace_before_packet(tmp_path):
    order: list[str] = []

    def handler(request):
        order.append("packet")
        return httpx.Response(200, text="<html>ok</html>")

    env = await _env(tmp_path, handler)
    try:
        await _authorize(env)
        resp = await env.guard.send(OutboundRequest(
            url="http://t/", method="GET", initiator="probe", scan_id="s1",
        ))
        assert resp.status == 200 and resp.body_snippet.startswith("<html>")
        assert env.spy.calls == ["trace"] and order == ["packet"]
    finally:
        await env.close()


async def test_unauthorized_never_sends(tmp_path):
    sent: list[str] = []

    def handler(request):
        sent.append("packet")
        return httpx.Response(200)

    env = await _env(tmp_path, handler)
    try:
        with pytest.raises(AuthorizationDenied) as ei:
            await env.guard.send(OutboundRequest(
                url="http://evil/", method="GET", initiator="probe"))
        assert ei.value.reason == "unauthorized"
        assert sent == [] and env.spy.calls == []  # 零发包零 trace
    finally:
        await env.close()


async def test_ci_mode_denies_without_interaction(tmp_path):
    env = await _env(tmp_path, lambda r: httpx.Response(200), ci=True)
    try:
        with pytest.raises(AuthorizationDenied) as ei:
            await env.guard.send(OutboundRequest(
                url="http://t/", method="GET", initiator="probe"))
        assert ei.value.reason == "ci_mode"
    finally:
        await env.close()


async def test_check_returns_decision_without_sending(tmp_path):
    order: list[str] = []

    def handler(request):
        order.append("packet")
        return httpx.Response(200)

    env = await _env(tmp_path, handler)
    try:
        d = await env.guard.check(OutboundRequest(
            url="http://x/", method="GET", initiator="probe"))
        assert d.allowed is False and d.deny_reason is not None
        assert order == [] and env.spy.calls == []  # check 不发包不落 trace
    finally:
        await env.close()


async def test_check_not_allowed_denies(tmp_path):
    env = await _env(tmp_path, lambda r: httpx.Response(200))
    try:
        await _authorize(env, checks=["sensitive-files"])
        with pytest.raises(AuthorizationDenied) as ei:
            await env.guard.send(OutboundRequest(
                url="http://t/", method="GET", initiator="detector:sqli-error",
                check_id="sqli-error",
            ))
        assert ei.value.reason == "check_not_allowed"
    finally:
        await env.close()


async def test_send_records_trace_with_result(tmp_path):
    env = await _env(tmp_path, lambda r: httpx.Response(200, text="x"))
    try:
        await _authorize(env)
        await env.guard.send(OutboundRequest(
            url="http://t/a", method="GET", initiator="probe", scan_id="scan-9",
        ))
        tv = await env.real.get_trace_timeline("scan-9")
        assert tv.http_traces and tv.http_traces[0].initiator == "probe"
        assert tv.http_traces[0].status == 200      # 回填生效
        assert tv.http_traces[0].latency_ms is not None
    finally:
        await env.close()


async def test_send_goes_through_token_bucket(tmp_path):
    import vulnhound.auth.ratelimit as rl

    calls: list[str] = []

    async def fake_acquire(self):  # noqa: ANN001
        calls.append("acquire")
        return 0

    env = await _env(tmp_path, lambda r: httpx.Response(200, text="x"), rate=5)
    try:
        await _authorize(env)
        orig = rl.TokenBucket.acquire
        rl.TokenBucket.acquire = fake_acquire  # type: ignore[method-assign]
        try:
            await env.guard.send(OutboundRequest(
                url="http://t/", method="GET", initiator="probe"))
        finally:
            rl.TokenBucket.acquire = orig  # type: ignore[method-assign]
        assert calls, "send 必须经令牌桶"
    finally:
        await env.close()
