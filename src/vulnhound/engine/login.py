"""配置凭据登录执行器：SessionInfo 的 "config" 来源生产者。

DVWA 式登录口建模：GET 登录页采集会话 cookie 与 CSRF 隐藏字段 →
POST 凭据 → GET 根路径自检（重定向回登录口 = 失败）。只经 GateKeeper
出站（trace 全留痕）；任何一步失败返回 None，管线回退匿名扫描。
"""

from dataclasses import dataclass
from urllib.parse import urlencode, urljoin

from selectolax.parser import HTMLParser, Node

from vulnhound.contracts.authz import OutboundRequest
from vulnhound.contracts.engine import SessionInfo
from vulnhound.contracts.errors import AuthorizationDenied, OutboundError
from vulnhound.contracts.protocols import GateKeeper
from vulnhound.engine.httpbuild import FORM_CT

_REDIRECTS = (301, 302, 303, 307, 308)


@dataclass(frozen=True, slots=True)
class LoginConfig:
    """登录凭据与登录口位置（凭据只经 env 注入，绝不入库/入报告）。"""

    username: str
    password: str
    login_path: str = "login.php"  # 相对扫描根的登录口路径


@dataclass(frozen=True, slots=True)
class _LoginForm:
    action: str  # 绝对 URL
    fields: dict[str, str]  # 名值对（隐藏字段/提交钮原样，密码与用户名待填）
    password_name: str
    username_name: str | None  # 无独立用户名框时密码框前最后一个文本字段兜底


class ConfigLoginExecutor:
    """established_by="config"：凭据登录并产出可注入全管线出站的 SessionInfo。"""

    def __init__(self, keeper: GateKeeper) -> None:
        self._keeper = keeper

    async def establish(
        self, root: str, cfg: LoginConfig, *, scan_id: str = ""
    ) -> SessionInfo | None:
        url = urljoin(root, cfg.login_path)
        try:
            page = await self._keeper.send(OutboundRequest(
                url=url, method="GET", initiator="login", scan_id=scan_id,
            ))
            if page.status != 200 or "html" not in page.headers.get(
                "content-type", ""
            ).lower():
                return None
            form = self._login_form(page.body_snippet, page_url=url)
            if form is None:
                return None
            cookies = dict(page.set_cookies)
            if not cookies:
                return None  # 无会话 cookie 无从建立登录态
            fields = dict(form.fields)
            fields[form.password_name] = cfg.password
            if form.username_name:
                fields[form.username_name] = cfg.username
            session = SessionInfo(cookies=cookies, headers={}, established_by="config")
            posted = await self._keeper.send(OutboundRequest(
                url=form.action, method="POST",
                body=urlencode(fields), content_type=FORM_CT,
                initiator="login", scan_id=scan_id,
            ), session=session)
            session.cookies.update(posted.set_cookies)
            if posted.status not in (200, *_REDIRECTS):
                return None
            # 自检：根路径重定向回登录口 = 会话未建立
            check = await self._keeper.send(OutboundRequest(
                url=root, method="GET", initiator="login", scan_id=scan_id,
            ), session=session)
            location = check.headers.get("location", "").lower()
            if check.status in _REDIRECTS and "login" in location:
                return None
            return session
        except (AuthorizationDenied, OutboundError):
            return None  # 登录是增益能力：失败回退匿名扫描，不熔断管线

    @staticmethod
    def _login_form(html: str, *, page_url: str) -> _LoginForm | None:
        """页面里第一个含密码框的表单。隐藏字段（CSRF token）与提交钮值
        原样保留——与浏览器提交形态一致；密码框值不落在解析产物里。
        """
        for form in HTMLParser(html).css("form"):
            named: list[tuple[str, Node]] = []
            for el in form.css("input,select,textarea"):
                name = el.attrs.get("name")
                if name:
                    named.append((name, el))
            pwd_name = next(
                (n for n, el in named
                 if (el.attrs.get("type") or "").lower() == "password"),
                None,
            )
            if pwd_name is None:
                continue
            if (form.attrs.get("method") or "GET").upper() != "POST":
                continue  # GET 登录表单（罕见）不属本执行器范围
            fields: dict[str, str] = {}
            username_name: str | None = None
            for name, el in named:
                t = (el.attrs.get("type") or "text").lower()
                if name == pwd_name:
                    fields[name] = ""  # 凭据由 establish 注入
                else:
                    fields[name] = el.attrs.get("value") or ""
                    if username_name is None and t not in (
                        "hidden", "submit", "button", "file"
                    ):
                        username_name = name  # 密码框前第一个普通字段视为用户名
            action = urljoin(
                page_url, (form.attrs.get("action") or "").strip() or page_url)
            return _LoginForm(
                action=action, fields=fields,
                password_name=pwd_name, username_name=username_name,
            )
        return None
