"""crawler 单测：链接/表单/上传/登录抽取、同源限制、深度/页数上限、容错。"""

from tests.engine.helpers import ScriptedSend, resp
from vulnhound.contracts.errors import OutboundError
from vulnhound.engine.crawler import CrawlConfig, Crawler

ROOT = "http://t/"
PAGE2 = '<a href="/search.php?q=2">deep</a>'

INDEX_HTML = """
<html><body>
<a href="/page2.php">p2</a>
<a href="/search.php?q=1&amp;lang=en">search</a>
<a href="https://evil.com/x">ext</a>
<a href="#frag">skip</a>
<a href="javascript:void(0)">js</a>
<form method="post" action="/login.php">
  <input type="text" name="user"><input type="password" name="pass">
  <input type="submit" name="Submit" value="Submit">
</form>
<form action="/upload.php" method="post" enctype="multipart/form-data">
  <input type="file" name="uploaded">
  <input type="hidden" name="MAX_FILE_SIZE" value="1048576">
</form>
<form method="get" action="/sqli.php">
  <input name="id" value="1"><input type="submit" name="Submit" value="Submit">
</form>
</body></html>
"""


def _default_send() -> ScriptedSend:
    s = ScriptedSend()
    s.on(lambda r: r.url == ROOT, resp(body=INDEX_HTML))  # 精确匹配：避免前缀误中其他同源页
    s.on("/page2.php", resp(body=PAGE2))
    s.on("evil.com", resp(body="<a href='http://t/deep-from-evil'>no</a>"))
    return s


async def test_crawl_harvests_all_entry_types():
    s = _default_send()
    sitemap = await Crawler(s).crawl(ROOT, scan_id="s1")
    by_url = {(e.method, e.url): e for e in sitemap.entries}

    # 带参链接 → url 入口（两个 query 参数）
    search = by_url[("GET", "http://t/search.php?q=1&lang=en")]
    assert search.entry_type == "url"
    assert [p.name for p in search.params] == ["q", "lang"]
    assert all(p.location == "query" for p in search.params)

    # POST 登录表单 → login 入口
    login = by_url[("POST", "http://t/login.php")]
    assert login.entry_type == "login"
    assert {p.name for p in login.params} == {"user", "pass", "Submit"}
    assert next(p for p in login.params if p.name == "Submit").value == "Submit"

    # 上传表单 → upload 入口（file 参数标记）
    upload = by_url[("POST", "http://t/upload.php")]
    assert upload.entry_type == "upload"
    fp = next(p for p in upload.params if p.name == "uploaded")
    assert fp.value_type == "file"

    # GET 表单 → 字段烤进 URL（含提交钮值，忠实还原浏览器形态）
    sqli = by_url[("GET", "http://t/sqli.php?id=1&Submit=Submit")]
    assert sqli.entry_type == "form"
    assert next(p for p in sqli.params if p.name == "id").value == "1"

    assert sitemap.target_id == "http://t"
    assert sitemap.stats["pages_crawled"] == 4  # / + page2 + search?q=1 + search?q=2(来自 page2)
    assert sitemap.stats["forms_found"] == 3
    assert sitemap.stats["logins_found"] == 1
    assert sitemap.stats["uploads_found"] == 1
    assert sitemap.stats["external_skipped"] == 1
    assert sitemap.stats["entries_found"] == len(sitemap.entries)
    assert all(e.id == f"s1:e{i}" for i, e in enumerate(sitemap.entries))  # 语义化 id


async def test_same_origin_only_external_recorded_not_crawled():
    s = _default_send()
    sitemap = await Crawler(s).crawl(ROOT)
    assert not any("evil.com" in r.url for r in s.requests)  # 外域零出站
    assert sitemap.stats["external_skipped"] == 1


async def test_depth_limit():
    s = _default_send()
    sitemap = await Crawler(s, config=CrawlConfig(max_depth=0)).crawl(ROOT)
    assert sitemap.stats["pages_crawled"] == 1  # 根页之外不再爬
    assert "http://t/page2.php" not in s.urls()


async def test_max_pages_limit():
    s = _default_send()
    sitemap = await Crawler(s, config=CrawlConfig(max_pages=1)).crawl(ROOT)
    assert sitemap.stats["pages_crawled"] == 1


async def test_non_html_content_skipped():
    s = ScriptedSend()
    s.on(ROOT, resp(body='{"a":1}', headers={"content-type": "application/json"}))
    sitemap = await Crawler(s).crawl(ROOT)
    assert sitemap.entries == [] and sitemap.stats["pages_crawled"] == 1


async def test_outbound_error_on_page_does_not_abort():
    s = ScriptedSend()
    s.on(ROOT, OutboundError("boom"))  # 根页失败 → 空地图但不抛
    sitemap = await Crawler(s).crawl(ROOT)
    assert sitemap.entries == [] and sitemap.stats["pages_crawled"] == 0


async def test_fragment_and_js_links_ignored():
    s = _default_send()
    await Crawler(s).crawl(ROOT)
    assert not any("#" in u for u in s.urls())
    assert not any("javascript" in u for u in s.urls())


async def test_exclude_paths_skips_session_killing_links():
    """exclude_paths：logout 等会话杀伤链接不爬（登录态存活的 M3 前提）。"""
    s = _default_send()
    s.on("/logout.php", resp(body="<html>bye</html>"))
    await Crawler(s, config=CrawlConfig(exclude_paths=("logout",))).crawl(ROOT)
    assert "http://t/logout.php" not in s.urls()  # 既不入队也不产入口


async def test_exclude_paths_applies_to_redirect_targets():
    """302 目标命中排除串也不跟随（重定向杀会话同理）。"""
    s = ScriptedSend()
    s.on(ROOT, resp(status=302, headers={"location": "/logout.php"}))
    sitemap = await Crawler(s, config=CrawlConfig(exclude_paths=("logout",))).crawl(ROOT)
    assert sitemap.stats["pages_crawled"] == 1  # 只有根页本身
    assert not any("logout" in u for u in s.urls())  # 重定向目标被排除，未跟随
