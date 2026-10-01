"""检测器判定单测（mock 响应）：报错样例/延时模拟/编码样例/回显计数/上传/字典。"""

from tests.engine.helpers import ScriptedSend, resp
from vulnhound.contracts.engine import Entry, Param
from vulnhound.contracts.errors import OutboundError
from vulnhound.contracts.protocols import EngineCtx
from vulnhound.engine.detectors.sensitive import fingerprint_of
from vulnhound.engine.detectors.sqli import match_sql_error
from vulnhound.engine.httpbuild import derived_canary
from vulnhound.vulndb import CheckRegistry

REG = CheckRegistry.load()

MYSQL_ERR = "<html>ERROR: You have an error in your SQL syntax; check the manual"
PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon"


def qentry(url="http://t/sqli/?id=1", name="id") -> Entry:
    return Entry(
        id="s1:e1", url=url, method="GET",
        params=[Param(name=name, location="query")], entry_type="url",
    )


def ctx(check_id: str, send: ScriptedSend) -> EngineCtx:
    return EngineCtx(scan_id="s1", check=REG.get(check_id), send=send)


def baseline(**kw):
    return resp(body=kw.pop("body", "<html>ID: 1</html>"),
                elapsed_ms=kw.pop("elapsed_ms", 100.0), **kw)


# —— sqli-error ——

async def test_sqli_error_detector_hits_mysql():
    s = ScriptedSend()
    s.on("id=%27", resp(body=MYSQL_ERR))  # 首个 payload "'" 即报错
    findings = await REG.make_detector("sqli-error").detect(qentry(), baseline(), ctx("sqli-error", s))
    assert len(findings) == 1
    f = findings[0]
    assert f.check_id == "sqli-error" and f.matched_param == "id" and f.confidence == "high"
    assert "MySQL" in f.matched_signal
    assert f.trigger_request is not None and "id=%27" in f.trigger_request.url
    assert f.evidence_id.endswith(":ev0")
    assert len([r for r in s.requests if "id=" in r.url]) == 1  # 命中即止（低影响）


async def test_sqli_error_detector_clean_response_no_finding():
    s = ScriptedSend()
    findings = await REG.make_detector("sqli-error").detect(qentry(), baseline(), ctx("sqli-error", s))
    assert findings == []


def test_sql_error_signature_table_covers_dialects():
    cases = [
        ("MySQL", MYSQL_ERR),
        ("MySQL", "Warning: mysql_query(): supplied argument is not a valid MySQL"),
        ("PostgreSQL", "ERROR:  syntax error at or near \"1\""),
        ("SQLite", "unrecognized token: \"1'\""),
        ("MSSQL", "Unclosed quotation mark after the character string '1'"),
        ("Oracle", "ORA-00933: SQL command not properly ended"),
    ]
    for dialect, body in cases:
        hit = match_sql_error(body)
        assert hit is not None and hit[0] == dialect, body
    assert match_sql_error("<html>normal page</html>") is None


async def test_detector_swallows_outbound_error():
    s = ScriptedSend()
    s.on("id=", OutboundError("timeout"))
    findings = await REG.make_detector("sqli-error").detect(qentry(), baseline(), ctx("sqli-error", s))
    assert findings == []  # 网络失败：不产生 finding、不抛出


# —— sqli-blind-time ——

async def test_sqli_blind_time_delay_vs_baseline():
    s = ScriptedSend()
    s.on("SLEEP", resp(body="<html>ID: 1</html>", elapsed_ms=5200))
    s.on("BENCHMARK", resp(body="<html>ID: 1</html>", elapsed_ms=5200))
    s.on("WAITFOR", resp(body="<html>ID: 1</html>", elapsed_ms=5200))
    findings = await REG.make_detector("sqli-blind-time").detect(
        qentry(), baseline(elapsed_ms=100.0), ctx("sqli-blind-time", s))
    assert len(findings) == 1 and findings[0].confidence == "medium"
    assert "延时" in findings[0].matched_signal
    assert findings[0].trigger_request is not None and "SLEEP" in findings[0].trigger_request.url


async def test_sqli_blind_time_normal_latency_no_finding():
    s = ScriptedSend()
    findings = await REG.make_detector("sqli-blind-time").detect(
        qentry(), baseline(elapsed_ms=100.0), ctx("sqli-blind-time", s))
    assert findings == []


# —— xss-reflected ——

CANARY = derived_canary("s1:xss-reflected:s1:e1:name")  # 种子=scan:check:entry:参数名


def _xss(body: str):
    s = ScriptedSend()
    s.on("name=", resp(body=body))
    entry = Entry(id="s1:e1", url="http://t/xss/?name=a", method="GET",
                  params=[Param(name="name", location="query")], entry_type="url")
    return REG.make_detector("xss-reflected").detect(entry, baseline(), ctx("xss-reflected", s))


async def test_xss_body_context_reflection():
    findings = await _xss(f"<p>Hello {CANARY}</p>")
    assert len(findings) == 1 and "HTML body" in findings[0].matched_signal


async def test_xss_attribute_context_reflection():
    findings = await _xss(f'<input value="{CANARY}">')
    assert len(findings) == 1 and "属性值" in findings[0].matched_signal


async def test_xss_js_context_reflection():
    findings = await _xss(f"<script>var x = '{CANARY}';</script>")
    assert len(findings) == 1 and "JS" in findings[0].matched_signal


async def test_xss_no_reflection_no_finding():
    findings = await _xss("<p>Hello guest</p>")
    assert findings == []


# —— cmd-injection ——

CMD_CANARY = derived_canary("s1:cmd-injection:s1:e1:ip")


def _cmd(body: str):
    s = ScriptedSend()
    s.on("ip=", resp(body=body))
    entry = Entry(id="s1:e1", url="http://t/exec/?ip=127.0.0.1", method="GET",
                  params=[Param(name="ip", location="query")], entry_type="url")
    return REG.make_detector("cmd-injection").detect(entry, baseline(), ctx("cmd-injection", s))


async def test_cmd_executed_output_detected():
    findings = await _cmd(f"<pre>PING 127.0.0.1: 56 bytes\n{CMD_CANARY}</pre>")
    assert len(findings) == 1 and findings[0].confidence == "high"
    assert "执行回显" in findings[0].matched_signal


async def test_cmd_plain_reflection_not_detected():
    # 反射页把"实际注入的输入"原样回显——每种语法的 payload 出现次数都与 canary 相等 → 不误报
    from urllib.parse import parse_qs, urlsplit

    def reflect(r):
        value = parse_qs(urlsplit(r.url).query).get("ip", [""])[0]
        return resp(body=f"<p>you said: {value}</p>")

    s = ScriptedSend()
    s.on("ip=", reflect)
    entry = Entry(id="s1:e1", url="http://t/exec/?ip=127.0.0.1", method="GET",
                  params=[Param(name="ip", location="query")], entry_type="url")
    findings = await REG.make_detector("cmd-injection").detect(
        entry, baseline(), ctx("cmd-injection", s))
    assert findings == []


# —— file-inclusion ——

async def test_fileinc_traversal_reads_passwd():
    s = ScriptedSend()
    s.on("passwd", resp(body=PASSWD))
    findings = await REG.make_detector("file-inclusion").detect(
        qentry(url="http://t/fi/?page=include.php", name="page"), baseline(),
        ctx("file-inclusion", s))
    assert len(findings) == 1 and "passwd" in findings[0].matched_signal


async def test_fileinc_baseline_already_contains_fingerprint():
    s = ScriptedSend()
    s.on("passwd", resp(body=PASSWD))
    findings = await REG.make_detector("file-inclusion").detect(
        qentry(url="http://t/fi/?page=include.php", name="page"),
        baseline(body=f"<pre>{PASSWD}</pre>"),  # 页面本身就展示 passwd（极端情形）→ 不算
        ctx("file-inclusion", s))
    assert findings == []


def test_fileinc_fingerprint_dispatch():
    from vulnhound.engine.detectors.fileinc import fingerprints_for

    assert [k for k, _ in fingerprints_for("../../../../etc/hosts")] == ["hosts"]
    assert [k for k, _ in fingerprints_for("php://filter/resource=/etc/passwd")] == ["passwd"]
    assert fingerprints_for("../../../../etc/shadow") == []  # 未收录文件不判定


# —— file-upload ——

UPLOAD_CANARY = derived_canary("s1:file-upload:s1:e3:upload")
UPLOAD_ENTRY = Entry(
    id="s1:e3", url="http://t/upload.php", method="POST",
    params=[Param(name="MAX_FILE_SIZE", location="form", value="1048576"),
            Param(name="uploaded", location="form", value_type="file")],
    entry_type="upload",
)


async def test_upload_probe_and_echo():
    s = ScriptedSend()
    s.on("upload.php", resp(body=f"<pre>{UPLOAD_CANARY}.php uploaded to uploads/</pre>"
                                  f"<a href='uploads/vh_probe_{UPLOAD_CANARY}.php'>link</a>"))
    findings = await REG.make_detector("file-upload").detect(
        UPLOAD_ENTRY, baseline(), ctx("file-upload", s))
    assert len(findings) == 1 and findings[0].confidence == "medium"
    (req,) = s.requests
    assert req.method == "POST" and (req.content_type or "").startswith("multipart/form-data")
    assert f"filename=\"vh_probe_{UPLOAD_CANARY}.php\"" in (req.body or "")
    assert UPLOAD_CANARY in (req.body or "")  # 探测内容为无害 echo canary


async def test_upload_skips_non_upload_entry():
    s = ScriptedSend()
    findings = await REG.make_detector("file-upload").detect(
        qentry(), baseline(), ctx("file-upload", s))
    assert findings == [] and s.requests == []


# —— sensitive-files ——

async def test_sensitive_dictionary_hits():
    s = ScriptedSend()
    s.on(".git/HEAD", resp(body="ref: refs/heads/main"))
    s.on(lambda r: r.url.endswith("/.env"), resp(body="APP_KEY=base64:xxx\nDB_HOST=127.0.0.1"))
    s.on("setup.php", resp(body="<button>Create / Reset Database</button>"))
    # .env.bak / .git/config 等其余字典项走默认响应（无指纹）→ 不产出
    entry = Entry(id="s1:e9", url="http://t/", method="GET", entry_type="url")
    findings = await REG.make_detector("sensitive-files").detect(
        entry, baseline(), ctx("sensitive-files", s))
    assert {f.matched_signal.split(" ")[2] for f in findings} == {".git/HEAD", ".env", "setup.php"}
    assert all(f.confidence == "high" and f.trigger_request is not None for f in findings)
    assert all(r.url.startswith("http://t/") and r.initiator == "detector:sensitive-files"
               for r in s.requests)


async def test_sensitive_404_or_no_fingerprint_not_detected():
    s = ScriptedSend()
    s.on("404-path", resp(status=404, body="ref: refs/heads/main"))  # 状态码不符
    entry = Entry(id="s1:e9", url="http://404-path/", method="GET", entry_type="url")
    findings = await REG.make_detector("sensitive-files").detect(
        entry, baseline(), ctx("sensitive-files", s))
    assert findings == []


def test_sensitive_fingerprint_routing():
    assert fingerprint_of("http://t/.git/HEAD")[0] == ".git/head"  # 键统一小写，命中不区分
    assert fingerprint_of(".env.bak") is not None  # .env 指纹覆盖备份变体
    assert fingerprint_of("backup.sql") is not None
    assert fingerprint_of("random.txt") is None  # 无指纹路径不判定
