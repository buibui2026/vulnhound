"""AuthGuard 契约测试：唯一出站口，先落 trace 再发包（不变量 D），fail-closed。

每个用例经 _env() 创建（store + guard），必须在 finally 中 await close()——
泄漏的 aiosqlite 连接线程会跨事件循环死锁（已踩坑）。
"""

import tempfile
from pathlib import Path

import httpx
import pytest

from tests.contracts.bases import GateHarness, GateKeeperContractTest
from vulnhound.auth.guard import AuthGuard
from vulnhound.contracts.authz import AuthorizationRecord, OutboundRequest
from vulnhound.contracts.engine import SessionInfo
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

    async def fake_acquire(self):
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


class FailingListStore(SpyStore):
    """清单读取必然失败的 store（模拟库损坏/IO 故障）。"""

    async def match_authorizations(self, url):
        raise RuntimeError("simulated store failure")


async def test_store_read_failure_is_fail_closed(tmp_path):
    """清单读取失败按未授权处理：绝不放行、绝不把异常漏给调用方（09-auth 错误处理）。"""
    sent: list[str] = []

    def handler(request):
        sent.append("packet")
        return httpx.Response(200)

    real = SqliteStore(tmp_path / "t.db")
    await real.__aenter__()
    http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    guard = AuthGuard(FailingListStore(real), http)
    try:
        with pytest.raises(AuthorizationDenied) as ei:
            await guard.send(OutboundRequest(
                url="http://t/", method="GET", initiator="probe"))
        assert ei.value.reason == "unauthorized"
        assert sent == []
        d = await guard.check(OutboundRequest(
            url="http://t/", method="GET", initiator="probe"))
        assert d.allowed is False  # check 同样 fail-closed，不抛 RuntimeError
    finally:
        await http.aclose()
        await real.__aexit__(None, None, None)


async def test_check_reports_rate_limited_with_retry_after(tmp_path):
    """授权通过但令牌耗尽：check 不等待，返回 RATE_LIMITED + retry_after_ms。"""
    from vulnhound.contracts.authz import DenyReason, Scope

    env = await _env(tmp_path, lambda r: httpx.Response(200))
    try:
        await env.real.save_authorization(AuthorizationRecord(
            target_pattern="http://t/*", allowed_check_ids="all",
            scope=Scope(max_rate=1),  # 容量 1：发一包即耗尽
            expires_at="2099-01-01T00:00:00", approved_by="api:test",
        ))
        first = await env.guard.check(OutboundRequest(
            url="http://t/", method="GET", initiator="probe"))
        assert first.allowed is True and first.deny_reason is None
        await env.guard.send(OutboundRequest(
            url="http://t/", method="GET", initiator="probe"))  # 耗尽令牌
        second = await env.guard.check(OutboundRequest(
            url="http://t/", method="GET", initiator="probe"))
        assert second.allowed is False
        assert second.deny_reason is DenyReason.RATE_LIMITED
        assert second.retry_after_ms is not None and second.retry_after_ms > 0
    finally:
        await env.close()


async def test_rate_limit_does_not_block_other_targets(tmp_path):
    """A 目标令牌耗尽需等待时，B 目标请求立即放行（等待异步化、per-target 隔离）。"""
    import time as _time

    from vulnhound.contracts.authz import Scope

    env = await _env(tmp_path, lambda r: httpx.Response(200))
    try:
        for host in ("a", "b"):
            await env.real.save_authorization(AuthorizationRecord(
                target_pattern=f"http://{host}/*", allowed_check_ids="all",
                scope=Scope(max_rate=1),
                expires_at="2099-01-01T00:00:00", approved_by="api:test",
            ))
        await env.guard.send(OutboundRequest(
            url="http://a/1", method="GET", initiator="probe"))  # A 桶空
        start = _time.monotonic()
        await env.guard.send(OutboundRequest(
            url="http://b/1", method="GET", initiator="probe"))  # B 不等 A
        assert _time.monotonic() - start < 0.5
    finally:
        await env.close()


class TestAuthGuardContract(GateKeeperContractTest):
    """§6 出站门卫共享契约：AuthGuard 实现注册。"""

    def setup_method(self):
        self._tmpdirs: list[tempfile.TemporaryDirectory[str]] = []
        self._http: httpx.AsyncClient | None = None

    def teardown_method(self):
        for td in self._tmpdirs:
            td.cleanup()
        self._tmpdirs.clear()

    async def make_harness(self, *, ci: bool = False) -> GateHarness:
        td = tempfile.TemporaryDirectory()
        self._tmpdirs.append(td)
        real = SqliteStore(Path(td.name) / "contract.db")
        await real.__aenter__()
        packets: list[str] = []
        events: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            packets.append(request.url.path)
            events.append("packet")
            return httpx.Response(200, text="ok")

        http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        self._http = http
        spy = EventSpyStore(real, events)
        gate = AuthGuard(spy, http, ci=ci)
        return GateHarness(gate=gate, store=real, packets=packets, events=events)

    async def close_harness(self, h: GateHarness) -> None:
        if self._http is not None:
            await self._http.aclose()
            self._http = None
        await h.store.__aexit__(None, None, None)  # type: ignore[attr-defined]
        for td in self._tmpdirs:
            td.cleanup()
        self._tmpdirs.clear()


class EventSpyStore(SpyStore):
    """把 trace 落库并入跨层顺序记录（events 与 packet 同列表）。"""

    def __init__(self, real: SqliteStore, events: list[str]):
        super().__init__(real)
        self._events = events

    async def append_http_trace(self, row):
        self._events.append("trace")
        return await self.real.append_http_trace(row)


# —— M3：POST 请求体 / 请求级头 / trace_id / set_cookies 消费（契约三处同步之一）——


async def test_send_transmits_body_content_type_and_headers(tmp_path):
    """POST 型出站：body 原样传输，content_type 进头，请求级头优先于会话头。"""
    captured: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured.append(request)
        return httpx.Response(200, text="ok")

    env = await _env(tmp_path, handler)
    try:
        await _authorize(env)
        session = SessionInfo(
            cookies={"SID": "abc"}, headers={"X-Session": "session"},
            established_by="config",
        )
        resp = await env.guard.send(OutboundRequest(
            url="http://t/login", method="POST", initiator="login",
            body="a=1&b=2", content_type="application/x-www-form-urlencoded",
            headers={"X-Probe": "yes", "X-Session": "request"},
        ), session=session)
        sent = captured[0]
        assert sent.content == b"a=1&b=2"
        assert sent.headers["content-type"] == "application/x-www-form-urlencoded"
        assert sent.headers["x-probe"] == "yes"
        assert sent.headers["x-session"] == "request"  # 请求级覆盖会话头
        assert "SID=abc" in sent.headers["cookie"]  # 会话 cookie 照常注入
        assert resp.status == 200
    finally:
        await env.close()


async def test_send_returns_trace_id_and_set_cookies(tmp_path):
    """trace_id 直连落库行（evidence 取证链）；Set-Cookie 解析进 set_cookies。"""

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200, text="x", headers={"Set-Cookie": "PHPSESSID=xyz; path=/"})

    env = await _env(tmp_path, handler)
    try:
        await _authorize(env)
        resp = await env.guard.send(OutboundRequest(
            url="http://t/", method="GET", initiator="login", scan_id="s-login"))
        assert resp.set_cookies.get("PHPSESSID") == "xyz"
        assert resp.trace_id
        timeline = await env.real.get_trace_timeline("s-login")
        assert timeline.http_traces[0].id == resp.trace_id
    finally:
        await env.close()
