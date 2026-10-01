"""M3 管线会话注入单测：RECON 登录 → SessionInfo 闭包进全程出站。"""

from vulnhound.contracts.authz import GuardDecision, OutboundRequest
from vulnhound.contracts.engine import BaselineResponse, Verdict
from vulnhound.contracts.protocols import Detector, Verifier
from vulnhound.contracts.state import ScanPhase
from vulnhound.contracts.vulndb import CheckDef
from vulnhound.engine.login import LoginConfig
from vulnhound.orchestrator.pipeline import ScanPipelineExecutor
from vulnhound.orchestrator.scheduler import PhaseTask
from vulnhound.store.store import SqliteStore

LOGIN_HTML = (
    '<form action="login.php" method="post">'
    '<input type="hidden" name="user_token" value="tok1">'
    '<input type="text" name="username">'
    '<input type="password" name="password">'
    '<input type="submit" name="Login" value="Login"></form>'
)
INDEX_HTML = (
    '<form action="exec" method="post"><input name="ip">'
    '<input type="submit" name="Submit" value="Go"></form>'
)


def _resp(status=200, *, html="", cookies=None, location=None, ctype="text/html"):
    headers = {"content-type": ctype}
    if location:
        headers["location"] = location
    return BaselineResponse(
        status=status, elapsed_ms=1.0, body_digest="0" * 16,
        body_snippet=html, headers=headers, set_cookies=cookies or {},
    )


class LoginKeeper:
    """登录成功 + 单表单页；记录每个请求是否携带会话。"""

    def __init__(self) -> None:
        self.with_session: list[bool] = []
        self.logged_in = False

    async def check(self, req, *, ci=None):
        return GuardDecision(allowed=True)

    async def send(self, req, *, session=None, timeout=30.0):
        self.with_session.append(session is not None)
        url, method = req.url, req.method
        if method == "GET" and url.endswith("login.php"):
            return _resp(html=LOGIN_HTML, cookies={"PHPSESSID": "s1"})
        if method == "POST" and url.endswith("login.php"):
            self.logged_in = "username=admin" in (req.body or "")
            return _resp(302, location="index.php")
        if method == "GET" and url.rstrip("/") == "http://t":
            if self.logged_in:
                return _resp(html=INDEX_HTML)
            return _resp(302, location="login.php")
        return _resp(html=INDEX_HTML)


class SpyDetector(Detector):
    """探测即记录：会话注入与否由 keeper 侧断言。"""

    check_id = "spy-check"

    def __init__(self) -> None:
        self.probed = 0

    async def detect(self, entry, baseline, ctx):
        self.probed += 1
        await ctx.send(OutboundRequest(
            url=entry.url, method="GET", initiator="detector:spy-check",
            scan_id=ctx.scan_id,
        ))
        return []


class NullVerifier(Verifier):
    async def verify(self, candidate, ctx):
        return Verdict(candidate_id=candidate.id, result="refuted")


def _stub_registry(check: CheckDef, detector: SpyDetector):
    class StubRegistry:
        def checks(self):
            return [check]

        def get(self, check_id):
            return check

        def make_detector(self, check_id):
            return detector

        def make_verifier(self, check_id):
            return NullVerifier()

    return StubRegistry()


_CHECK = CheckDef(
    id="spy-check", name="spy", severity="low", applies_to=["form_field"],
    payloads=[], detector="spy", verifier="spy", remediation="",
)


async def _run(tmp_path, *, login: LoginConfig | None,
               keeper_cls: type[LoginKeeper] | None = None) -> tuple[LoginKeeper, SpyDetector]:
    keeper = (keeper_cls or LoginKeeper)()
    detector = SpyDetector()
    store = SqliteStore(tmp_path / "t.db")
    await store.__aenter__()
    try:
        scan = await store.create_scan("http://t/", [])
        executor = ScanPipelineExecutor(
            keeper, store, _stub_registry(_CHECK, detector), login=login,
        )
        for phase in (ScanPhase.RECON, ScanPhase.CRAWL, ScanPhase.DETECT):
            await executor.execute(PhaseTask(
                scan_id=scan.id, target="http://t/", phase=phase))
    finally:
        await store.__aexit__(None, None, None)
    return keeper, detector


async def test_pipeline_login_session_reaches_detector(tmp_path):
    keeper, detector = await _run(
        tmp_path, login=LoginConfig(username="admin", password="password"))
    assert keeper.logged_in
    assert detector.probed > 0  # 表单入口被检测
    # 会话建立前两包匿名（probe + 登录页 GET），其后全程出站携带 SessionInfo
    assert keeper.with_session[:2] == [False, False]
    assert all(s is True for s in keeper.with_session[2:])


async def test_pipeline_without_login_stays_anonymous(tmp_path):
    keeper, detector = await _run(tmp_path, login=None)
    assert not keeper.logged_in
    assert detector.probed == 0  # 未登录被 302 挡住：无表单入口可测
    assert not any(keeper.with_session)


async def test_rate_limited_check_still_schedules_detection(tmp_path):
    """限速是节奏不是授权：check()=RATE_LIMITED 不得静默丢弃检测项（M3 踩坑）。"""

    class RateLimitedKeeper(LoginKeeper):
        async def check(self, req, *, ci=None):
            from vulnhound.contracts.authz import DenyReason
            return GuardDecision(
                allowed=False, deny_reason=DenyReason.RATE_LIMITED,
                retry_after_ms=200)

    _, detector = await _run(
        tmp_path, login=LoginConfig(username="admin", password="password"),
        keeper_cls=RateLimitedKeeper,
    )
    assert detector.probed > 0  # RATE_LIMITED 下检测照常执行（send 内部按桶等待）
