"""轻量 BFS 同源爬虫：链接（带参）/表单/上传点/登录表单 → SiteMap。

窄爬虫约束：只经注入的 send 出站；外域只记不爬（授权边界）；
深度/页数上限可配（默认 depth=3, max_pages=200）。
会话保持由编排层闭包进 send——爬虫自身不落地任何状态；
不跟随跳转后的最终 URL（BaselineResponse 不携带），根路径 302 场景
由编排层以重定向目标直接补种。
"""

from collections import deque
from collections.abc import Callable
from dataclasses import dataclass
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

from selectolax.parser import HTMLParser

from vulnhound.contracts.authz import OutboundRequest
from vulnhound.contracts.engine import Entry, Param, SiteMap
from vulnhound.contracts.errors import OutboundError
from vulnhound.contracts.protocols import GateSender

_SKIP_HREF_PREFIX = ("javascript:", "mailto:", "tel:", "data:")

AddEntry = Callable[[str, str, "list[Param]", str, str], None]


@dataclass(frozen=True, slots=True)
class CrawlConfig:
    max_depth: int = 3
    max_pages: int = 200
    exclude_paths: tuple[str, ...] = ()  # 路径子串命中即不爬（logout 等会话杀伤链接）


def _normalize(url: str) -> str:
    parts = urlsplit(url)
    return urlunsplit((parts.scheme, parts.netloc, parts.path, parts.query, ""))


def _excluded(url: str, exclude_paths: tuple[str, ...]) -> bool:
    path = urlsplit(url).path.lower()
    return any(seg in path for seg in exclude_paths)


def _same_origin(url: str, origin: str) -> bool:
    p = urlsplit(url)
    scheme, _, netloc = origin.partition("://")
    return (p.scheme, p.netloc) == (scheme, netloc)


class Crawler:
    """构造时注入 GateSender（编排层包装 AuthGuard：限速+trace+会话全在闭包里）。"""

    def __init__(self, send: GateSender, *, config: CrawlConfig | None = None) -> None:
        self._send = send
        self._cfg = config if config is not None else CrawlConfig()

    async def crawl(
        self, root_url: str, *, scan_id: str = "", initiator: str = "crawler"
    ) -> SiteMap:
        root = _normalize(root_url)
        parts = urlsplit(root)
        origin = f"{parts.scheme}://{parts.netloc}"
        prefix = f"{scan_id}:e" if scan_id else "crawl:e"
        visited: set[str] = {root}
        queue: deque[tuple[str, int]] = deque([(root, 0)])
        entries: list[Entry] = []
        seen: set[tuple[str, str, str]] = set()
        stats = {
            "pages_crawled": 0, "forms_found": 0, "uploads_found": 0,
            "logins_found": 0, "external_skipped": 0, "entries_found": 0,
        }

        def add_entry(
            url: str, method: str, params: list[Param], entry_type: str, source: str
        ) -> None:
            key = (method, url, entry_type)
            if key not in seen:
                seen.add(key)
                entries.append(Entry(
                    id=f"{prefix}{len(entries)}", url=url, method=method,  # type: ignore[arg-type]
                    params=params, entry_type=entry_type,  # type: ignore[arg-type]
                    discovered_from=source,
                ))

        while queue:
            url, depth = queue.popleft()
            if stats["pages_crawled"] >= self._cfg.max_pages:
                break
            try:
                resp = await self._send(OutboundRequest(
                    url=url, method="GET", initiator=initiator, scan_id=scan_id,
                ))
            except OutboundError:
                continue  # 单页失败不终止爬取（幂等重试属门卫职责）
            stats["pages_crawled"] += 1
            if resp.status in (301, 302, 303, 307, 308):
                location = resp.headers.get("location")
                if location:
                    nxt = _normalize(urljoin(url, location))
                    if (_same_origin(nxt, origin) and nxt not in visited
                            and not _excluded(nxt, self._cfg.exclude_paths)):
                        visited.add(nxt)
                        queue.append((nxt, depth))  # 重定向不消耗深度预算
                continue
            ctype = resp.headers.get("content-type", "")
            if "html" not in ctype.lower():
                continue
            add_entry(url, "GET", [], "url", url)  # 抓取页本身即 url 入口
            self._harvest_forms(resp.body_snippet, url, origin, add_entry, stats)
            self._harvest_links(
                resp.body_snippet, url, origin, depth, self._cfg.max_depth,
                add_entry, visited, queue, stats,
            )

        stats["entries_found"] = len(entries)
        return SiteMap(target_id=origin, entries=entries, stats=stats)

    # —— 抽取 ——
    def _harvest_forms(
        self, html: str, source: str, origin: str, add_entry: AddEntry, stats: dict[str, int]
    ) -> None:
        for form in HTMLParser(html).css("form"):
            method = (form.attrs.get("method") or "GET").upper()
            method = method if method in ("GET", "POST", "PUT", "PATCH", "DELETE") else "GET"
            action = _normalize(urljoin(source, form.attrs.get("action") or source))
            if not _same_origin(action, origin):
                continue
            fields: list[Param] = []
            is_upload = is_login = False
            for el in form.css("input,select,textarea"):
                name = el.attrs.get("name")
                if not name:
                    continue
                input_type = (el.attrs.get("type") or "text").lower()
                if el.tag == "input" and input_type == "file":
                    fields.append(Param(name=name, location="form", value_type="file"))
                    is_upload = True
                elif el.tag == "input" and input_type == "password":
                    is_login = True
                    fields.append(Param(name=name, location="form", value=el.attrs.get("value")))
                elif el.tag == "select":
                    options = el.css("option")
                    fields.append(Param(
                        name=name, location="form",
                        value=(options[0].attrs.get("value") if options else None),
                    ))
                else:
                    fields.append(Param(name=name, location="form", value=el.attrs.get("value")))
            if method == "GET":  # GET 表单把字段（含隐藏/提交钮值）烤进 URL，忠实还原浏览器形态
                query = urlencode([(p.name, p.value or "") for p in fields])
                entry_url = f"{action}?{query}" if query else action
            else:
                entry_url = action
            entry_type = "upload" if is_upload else ("login" if is_login else "form")
            add_entry(entry_url, method, fields, entry_type, source)
            stats["forms_found"] += 1
            if is_upload:
                stats["uploads_found"] += 1
            if is_login:
                stats["logins_found"] += 1

    def _harvest_links(
        self, html: str, source: str, origin: str, depth: int, max_depth: int,
        add_entry: AddEntry, visited: set[str], queue: deque, stats: dict[str, int],
    ) -> None:
        if depth >= max_depth:
            return
        for a in HTMLParser(html).css("a[href]"):
            href = a.attrs.get("href") or ""
            if not href or href.startswith("#") or href.startswith(_SKIP_HREF_PREFIX):
                continue
            link = _normalize(urljoin(source, href))
            if not _same_origin(link, origin):
                stats["external_skipped"] += 1  # 外域只记不爬（授权边界）
                continue
            if _excluded(link, self._cfg.exclude_paths):
                continue  # 会话杀伤链接（logout 等）：登录态爬取的存活前提
            pairs = parse_qsl(urlsplit(link).query, keep_blank_values=True)
            if pairs:  # 带参链接才是可测入口（entry_type=url）
                add_entry(
                    link, "GET",
                    [Param(name=k, location="query") for k, _ in pairs],
                    "url", source,
                )
            if link not in visited:
                visited.add(link)
                queue.append((link, depth + 1))
