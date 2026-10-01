"""RECON/CRAWL handler：probe→login→aux 顺序互不吞噬；爬取入 ctx.sitemaps。

装配沿用 tests/auth/test_guard.py 的 Env 模式（真 SqliteStore tmp +
MockTransport 门卫，finally 必须关 store 与 http client）；登录语义沿用
tests/engine/test_login.py 的 DVWA 式假站点（GET 登录页→POST 凭据→根自检）。
"""
from urllib.parse import parse_qsl

import httpx

from vulnhound.auth.guard import AuthGuard
from vulnhound.contracts.authz import AuthorizationRecord
from vulnhound.contracts.state import ScanPhase
from vulnhound.engine.crawler import CrawlConfig
from vulnhound.engine.login import LoginConfig
from vulnhound.orchestrator.phases.base import HandlerDeps, PhaseHandler
from vulnhound.orchestrator.phases.crawl import CrawlHandler
from vulnhound.orchestrator.phases.recon import ReconHandler, login_hook
from vulnhound.orchestrator.scan_context import ScanContext
from vulnhound.orchestrator.scheduler import PhaseTask
from vulnhound.store.store import SqliteStore

LOGIN_HTML = """
<form action="login.php" method="post">
  <input type="hidden" name="user_token" value="tok123" />
  <input type="text" name="username">
  <input type="password" name="password">
  <input type="submit" name="Login" value="Login">
</form>
"""

INDEX_HTML = """
<html><body>
<a href="/page?id=1">q-link</a>
<a href="http://evil/x">ext</a>
<form action="/search" method="post"><input name="q"></form>
</body></html>
"""

_HTML_CT = {"content-type": "text/html; charset=utf-8"}


class FakeSite:
    """DVWA 式假站点（tests/engine/test_login.py 的 FakeKeeper 同构）。

    GET 登录页下发会话 cookie；POST 凭据对→302、错→回登录页；
    根路径按登录态 200/302 回登录口（自检信号）。
    """

    def __init__(self, good: tuple[str, str] = ("admin", "password")) -> None:
        self.good = good
        self.logged_in = False
        self.hits = 0

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.hits += 1
        if request.method == "GET" and request.url.path == "/login.php":
            return httpx.Response(200, text=LOGIN_HTML, headers={
                **_HTML_CT, "Set-Cookie": "PHPSESSID=sess1"})
        if request.method == "POST" and request.url.path == "/login.php":
            fields = dict(parse_qsl(request.content.decode()))
            if (fields.get("username"), fields.get("password")) == self.good:
                self.logged_in = True
                return httpx.Response(302, headers={"location": "index.php"})
            return httpx.Response(200, text=LOGIN_HTML, headers=_HTML_CT)
        if request.method == "GET" and request.url.path == "/":
            if self.logged_in:
                return httpx.Response(200, text="<html>index</html>",
                                      headers=_HTML_CT)
            return httpx.Response(302, headers={"location": "login.php"})
        return httpx.Response(404, text="nf")


class CrawlSite:
    """两页小站：根页带带参链接/外域链接/POST 表单。"""

    def __init__(self) -> None:
        self.hits = 0

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.hits += 1
        if request.url.path == "/":
            return httpx.Response(200, text=INDEX_HTML, headers=_HTML_CT)
        return httpx.Response(200, text="<html>ok</html>", headers=_HTML_CT)


class ProbeSpyStore:
    """trace 落库侧观察：guard 先落 trace 再发包，initiator=probe 即记 'probe'。"""

    def __init__(self, real: SqliteStore, calls: list[str]):
        self.real = real
        self.calls = calls
        self.initiators: list[str] = []

    async def append_http_trace(self, row):
        self.initiators.append(row.initiator)
        if row.initiator == "probe":
            self.calls.append("probe")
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


async def _env(tmp_path, site, calls) -> Env:
    real = SqliteStore(tmp_path / "t.db")
    await real.__aenter__()
    spy = ProbeSpyStore(real, calls)
    http = httpx.AsyncClient(transport=httpx.MockTransport(site))
    guard = AuthGuard(spy, http, default_rate=1000)
    await real.save_authorization(AuthorizationRecord(
        target_pattern="http://t/*", allowed_check_ids="all",
        expires_at="2099-01-01T00:00:00", approved_by="api:test",
    ))
    return Env(guard, spy, real, http)


def _ctx(env) -> ScanContext:
    return ScanContext(scan_id="s1", target="http://t/", store=env.real,
                       keeper=env.guard, registry=None)


def _task(phase=ScanPhase.RECON) -> PhaseTask:
    return PhaseTask(scan_id="s1", target="http://t/", phase=phase)


def _record_login(calls):
    """包装真 login_hook：按 establish 结果记 'login'/'login-failed'。"""

    async def hook(ctx, deps, task) -> bool:
        ok = await login_hook(ctx, deps, task)
        calls.append("login" if ok else "login-failed")
        return ok

    return hook


def _deps(env, **kw) -> HandlerDeps:
    return HandlerDeps(store=env.real, keeper=env.guard, registry=None, **kw)


def test_handlers_satisfy_phase_protocol():
    """协议成员名是 phase（结构匹配即注册成功）。"""
    bare = HandlerDeps(store=None, keeper=None, registry=None)
    assert isinstance(ReconHandler(bare), PhaseHandler)
    assert isinstance(CrawlHandler(bare), PhaseHandler)
    assert ReconHandler(bare).phase is ScanPhase.RECON
    assert CrawlHandler(bare).phase is ScanPhase.CRAWL


async def test_recon_probe_login_aux_order(tmp_path):
    """probe → login_hook → aux_probe 顺序执行且互不吞噬（成功路径）。"""
    calls: list[str] = []
    site = FakeSite()
    env = await _env(tmp_path, site, calls)
    try:
        async def aux(scan_id: str, root: str) -> None:
            calls.append("aux")

        deps = _deps(env, login=LoginConfig(username="admin",
                                             password="password"),
                     aux_probe=aux)
        handler = ReconHandler(deps, hooks=[_record_login(calls)])
        ctx = _ctx(env)
        await handler.handle(ctx, _task())
        assert calls == ["probe", "login", "aux"]
        # 登录钩子经真门卫完成 DVWA 三段式（登录页/POST/根自检）
        assert env.spy.initiators == ["probe", "login", "login", "login"]
        session = ctx.sessions["s1"]
        assert session.established_by == "config"
        assert session.cookies == {"PHPSESSID": "sess1"}
    finally:
        await env.close()


async def test_recon_login_failure_falls_back_anonymous(tmp_path):
    """错误凭据页：establish 返回 None = 回退匿名（不抛异常、不阻塞 aux）。"""
    calls: list[str] = []
    site = FakeSite(good=("other", "secret"))  # 站点只认别的凭据
    env = await _env(tmp_path, site, calls)
    try:
        async def aux(scan_id: str, root: str) -> None:
            calls.append("aux")

        deps = _deps(env, login=LoginConfig(username="admin",
                                             password="wrong"),
                     aux_probe=aux)
        handler = ReconHandler(deps, hooks=[_record_login(calls)])
        ctx = _ctx(env)
        await handler.handle(ctx, _task())
        assert calls == ["probe", "login-failed", "aux"]
        assert ctx.sessions == {}  # 无会话：后续 phase 匿名出站
    finally:
        await env.close()


async def test_recon_hook_and_aux_failures_do_not_block(tmp_path):
    """钩子与插件探测失败均被吞噬：扫描不熔断（pipeline 语义沿用）。"""
    calls: list[str] = []
    env = await _env(tmp_path, FakeSite(), calls)
    try:
        async def boom_hook(ctx, deps, task) -> bool:
            raise RuntimeError("hook down")

        async def boom_aux(scan_id: str, root: str) -> None:
            raise RuntimeError("aux down")

        deps = _deps(env, aux_probe=boom_aux)
        handler = ReconHandler(deps, hooks=[boom_hook])
        await handler.handle(_ctx(env), _task())  # 不抛即通过
        assert calls == ["probe"]  # probe 已发出，失败步骤未阻断后续
    finally:
        await env.close()


async def test_login_hook_without_config_returns_false(tmp_path):
    """deps.login 缺席：login_hook 返回 False，零登录出站。"""
    calls: list[str] = []
    env = await _env(tmp_path, FakeSite(), calls)
    try:
        ctx = _ctx(env)
        assert await login_hook(ctx, _deps(env), _task()) is False
        assert env.spy.initiators == []  # 未产生任何登录流量
        assert ctx.sessions == {}  # 经 login_hook 的同一 ctx 仍无会话
    finally:
        await env.close()


async def test_crawl_populates_sitemap(tmp_path):
    """CrawlHandler 结果写入 ctx.sitemaps[scan_id]。"""
    calls: list[str] = []
    site = CrawlSite()
    env = await _env(tmp_path, site, calls)
    try:
        deps = _deps(env, crawl_config=CrawlConfig(max_depth=1))
        handler = CrawlHandler(deps)
        ctx = ScanContext(scan_id="s2", target="http://t/", store=env.real,
                          keeper=env.guard, registry=None)
        task = PhaseTask(scan_id="s2", target="http://t/", phase=ScanPhase.CRAWL)
        await handler.handle(ctx, task)
        sm = ctx.sitemaps["s2"]
        assert sm.target_id == "http://t"
        urls = {e.url for e in sm.entries}
        assert {"http://t/", "http://t/search", "http://t/page?id=1"} <= urls
        methods = {(e.url, e.method) for e in sm.entries}
        assert ("http://t/search", "POST") in methods  # 表单入口
        assert sm.stats["external_skipped"] == 1  # 外域只记不爬
    finally:
        await env.close()


async def test_sitemap_for_rebuilds_on_cache_miss(tmp_path):
    """缓存命中零重爬；失配（断点恢复）按需重建。"""
    calls: list[str] = []
    site = CrawlSite()
    env = await _env(tmp_path, site, calls)
    try:
        handler = CrawlHandler(_deps(env, crawl_config=CrawlConfig(max_depth=1)))
        ctx = ScanContext(scan_id="s2", target="http://t/", store=env.real,
                          keeper=env.guard, registry=None)
        task = PhaseTask(scan_id="s2", target="http://t/", phase=ScanPhase.CRAWL)
        await handler.handle(ctx, task)
        first = ctx.sitemaps["s2"]
        assert site.hits == 2  # 根页 + /page?id=1
        assert await handler.sitemap_for(ctx, task) is first  # 命中：不再爬
        assert site.hits == 2
        del ctx.sitemaps["s2"]  # 模拟断点恢复后缓存失配
        rebuilt = await handler.sitemap_for(ctx, task)
        assert rebuilt is not None and rebuilt is not first
        assert site.hits == 4  # 重建一次
        assert ctx.sitemaps["s2"] is rebuilt
    finally:
        await env.close()


async def test_crawl_uses_session_aware_sender(tmp_path):
    """RECON 建立的会话注入 CRAWL 出站（send_for 闭包语义）。"""
    calls: list[str] = []
    site = FakeSite()
    seen_cookies: list[str] = []
    orig = site.__call__

    def spy_site(request: httpx.Request) -> httpx.Response:
        cookie = request.headers.get("cookie", "")
        if request.url.path == "/":  # 只看根页请求（登录流程也打根页）
            seen_cookies.append(cookie)
        return orig(request)

    env = await _env(tmp_path, spy_site, calls)
    try:
        deps = _deps(env, login=LoginConfig(username="admin",
                                             password="password"))
        ctx = _ctx(env)
        await ReconHandler(deps, hooks=[login_hook]).handle(ctx, _task())
        handler = CrawlHandler(_deps(env, crawl_config=CrawlConfig(max_depth=0)))
        task = PhaseTask(scan_id="s1", target="http://t/", phase=ScanPhase.CRAWL)
        await handler.handle(ctx, task)
        # 首个根页请求是 probe（会话建立前，无 cookie 属预期）；
        # 登录自检与爬取根页都带 PHPSESSID（会话全程注入）
        assert seen_cookies[0] == ""
        assert seen_cookies[1:] and all(
            "PHPSESSID=sess1" in c for c in seen_cookies[1:])
        assert ctx.sitemaps["s1"].target_id == "http://t"
    finally:
        await env.close()
