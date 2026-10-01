"""ConfigLoginExecutor 单测：登录口表单解析、凭据 POST、会话自检（M3）。"""

from urllib.parse import parse_qsl

from vulnhound.contracts.authz import OutboundRequest
from vulnhound.contracts.engine import BaselineResponse, SessionInfo
from vulnhound.engine.httpbuild import FORM_CT
from vulnhound.engine.login import ConfigLoginExecutor, LoginConfig

LOGIN_HTML = """
<form action="login.php" method="post">
  <input type="hidden" name="user_token" value="tok123" />
  <input type="text" name="username">
  <input type="password" name="password">
  <input type="submit" name="Login" value="Login">
</form>
"""

NO_PWD_HTML = '<form action="search" method="post"><input name="q"></form>'


def _resp(
    status: int = 200, *, html: str = "", cookies: dict[str, str] | None = None,
    location: str | None = None, ctype: str = "text/html",
) -> BaselineResponse:
    headers = {"content-type": ctype}
    if location:
        headers["location"] = location
    return BaselineResponse(
        status=status, elapsed_ms=1.0, body_digest="0" * 16,
        body_snippet=html, headers=headers, set_cookies=cookies or {},
    )


class FakeKeeper:
    """DVWA 式登录假门卫：凭据对→302 + 根路径 200；错→200 回登录页 + 根 302。"""

    def __init__(self, *, good: tuple[str, str] = ("admin", "password")) -> None:
        self.good = good
        self.requests: list[OutboundRequest] = []
        self.sessions: list[SessionInfo | None] = []
        self.logged_in = False

    async def send(
        self, req: OutboundRequest, *, session: SessionInfo | None = None,
        timeout: float = 30.0,
    ) -> BaselineResponse:
        self.requests.append(req)
        self.sessions.append(session)
        if req.method == "GET" and req.url.endswith("login.php"):
            return _resp(html=LOGIN_HTML, cookies={"PHPSESSID": "sess1"})
        if req.method == "POST" and req.url.endswith("login.php"):
            fields = dict(parse_qsl(req.body or ""))
            if (fields.get("username"), fields.get("password")) == self.good:
                self.logged_in = True
                return _resp(302, location="index.php")
            return _resp(html=LOGIN_HTML)
        if req.method == "GET" and req.url.endswith("/"):
            if self.logged_in:
                return _resp(html="<html>index</html>")
            return _resp(302, location="login.php")
        return _resp(404, ctype="text/plain")


async def test_login_success_produces_config_session():
    keeper = FakeKeeper()
    session = await ConfigLoginExecutor(keeper).establish(
        "http://t/", LoginConfig(username="admin", password="password"),
        scan_id="s1",
    )
    assert session is not None
    assert session.established_by == "config"
    assert session.cookies == {"PHPSESSID": "sess1"}

    post = next(r for r in keeper.requests if r.method == "POST")
    fields = dict(parse_qsl(post.body or ""))
    assert fields["user_token"] == "tok123"  # CSRF 隐藏字段原样保留
    assert fields["username"] == "admin" and fields["password"] == "password"
    assert fields["Login"] == "Login"  # 提交钮值保持浏览器形态
    assert post.content_type == FORM_CT
    # 登录 POST 与自检请求都携带会话 cookie
    post_idx = keeper.requests.index(post)
    assert keeper.sessions[post_idx] is not None
    assert keeper.sessions[-1] is session


async def test_login_failure_falls_back_to_none():
    keeper = FakeKeeper(good=("other", "secret"))
    session = await ConfigLoginExecutor(keeper).establish(
        "http://t/", LoginConfig(username="admin", password="wrong"), scan_id="s1",
    )
    assert session is None  # 失败回退匿名（管线不熔断）


async def test_no_password_form_returns_none():
    class NoFormKeeper(FakeKeeper):
        async def send(self, req, *, session=None, timeout=30.0):
            if req.method == "GET" and req.url.endswith("login.php"):
                return _resp(html=NO_PWD_HTML, cookies={"SID": "x"})
            return await super().send(req, session=session, timeout=timeout)

    session = await ConfigLoginExecutor(NoFormKeeper()).establish(
        "http://t/", LoginConfig(username="a", password="b"), scan_id="s1",
    )
    assert session is None  # 页面无密码表单：无从登录
