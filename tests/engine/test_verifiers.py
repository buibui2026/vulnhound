"""验证器单测：差分确认、时间型多数决（抗抖动）、编码判定、低影响约束。"""

from tests.engine.helpers import ScriptedSend, resp
from vulnhound.contracts.authz import OutboundRequest
from vulnhound.contracts.engine import CandidateFinding
from vulnhound.contracts.errors import OutboundError
from vulnhound.contracts.protocols import EngineCtx
from vulnhound.engine.httpbuild import derived_canary
from vulnhound.vulndb import CheckRegistry

REG = CheckRegistry.load()
MYSQL_ERR = "You have an error in your SQL syntax"


def ctx(check_id: str, send) -> EngineCtx:
    return EngineCtx(scan_id="s1", check=REG.get(check_id), send=send)


def candidate(
    check_id: str, *, url="http://t/sqli/?id=1%27&Submit=Submit", param="id",
    entry_id="s1:e1",
) -> CandidateFinding:
    return CandidateFinding(
        id=f"{entry_id}:{check_id}:{param}:deadbeef", check_id=check_id,
        entry_id=entry_id, evidence_id=f"{entry_id}:{check_id}:{param}:deadbeef:ev0",
        matched_signal="test", confidence="high",
        trigger_request=OutboundRequest(
            url=url, method="GET", check_id=check_id,
            initiator=f"detector:{check_id}", scan_id="s1",
        ),
        matched_param=param,
    )


# —— sqli-error：报错二次确认 + 永真/永假差分 ——

async def test_sqli_error_verified_by_error_replay_and_differential():
    s = ScriptedSend()
    s.on(lambda r: r.url.endswith("%3D%271"), resp(body="<html>ID: 1 | Name: admin</html>"))
    s.on(lambda r: r.url.endswith("%3D%272"), resp(body="<html>ID: </html>"))
    s.on("id=", resp(body=MYSQL_ERR))  # 原样重放：报错复现
    v = await REG.make_verifier("sqli-error").verify(candidate("sqli-error"), ctx("sqli-error", s))
    assert v.result == "confirmed" and "差分" in (v.note or "")
    assert v.candidate_id.startswith("s1:e1:sqli-error") and v.evidence_ids


async def test_sqli_error_refuted_when_error_not_reproduced():
    s = ScriptedSend()
    s.on("id=", resp(body="<html>ID: 1</html>"))  # 重放无报错
    v = await REG.make_verifier("sqli-error").verify(candidate("sqli-error"), ctx("sqli-error", s))
    assert v.result == "refuted"


async def test_sqli_error_inconclusive_on_outbound_error():
    s = ScriptedSend()
    s.on("id=", OutboundError("down"))
    v = await REG.make_verifier("sqli-error").verify(candidate("sqli-error"), ctx("sqli-error", s))
    assert v.result == "inconclusive"


# —— sqli-blind-time：重放 ≥2 次多数决 ——

async def test_time_blind_majority_survives_one_flaky_replay():
    """重放 1 慢 1 快（网络抖动）→ 3 样本 2 命中 → confirmed。"""
    calls = []

    async def send(req):
        calls.append(req)
        return resp(elapsed_ms=5200 if len(calls) % 2 == 1 else 80)

    v = await REG.make_verifier("sqli-blind-time").verify(
        candidate("sqli-blind-time"), ctx("sqli-blind-time", send))
    assert v.result == "confirmed" and "1/2" in (v.note or "")
    assert len(calls) == 2  # 契约：重放恰好 2 次


async def test_time_blind_refuted_when_all_replays_fast():
    async def send(req):
        return resp(elapsed_ms=90)

    v = await REG.make_verifier("sqli-blind-time").verify(
        candidate("sqli-blind-time"), ctx("sqli-blind-time", send))
    assert v.result == "refuted" and "抖动" in (v.note or "")


async def test_time_blind_inconclusive_when_all_outbound_fail():
    async def send(req):
        raise OutboundError("down")

    v = await REG.make_verifier("sqli-blind-time").verify(
        candidate("sqli-blind-time"), ctx("sqli-blind-time", send))
    assert v.result == "inconclusive"


# —— xss-reflected：编码判定 ——

VCANARY = derived_canary("s1:e1:xss-reflected:name:deadbeef:verify")


async def _xss_verify(body: str):
    s = ScriptedSend()
    s.on("name=", resp(body=body))
    return await REG.make_verifier("xss-reflected").verify(
        candidate("xss-reflected", url="http://t/xss/?name=%3Cb%3Bcanary", param="name"),
        ctx("xss-reflected", s))


async def test_xss_confirmed_raw_tag_echo():
    v = await _xss_verify(f"<p>Hello <b>{VCANARY}</b></p>")
    assert v.result == "confirmed"


async def test_xss_refuted_when_encoded():
    v = await _xss_verify(f"&lt;b&gt;{VCANARY}&lt;/b&gt;")
    assert v.result == "refuted" and "编码" in (v.note or "")


async def test_xss_inconclusive_when_absent():
    v = await _xss_verify("<p>nothing</p>")
    assert v.result == "inconclusive"


# —— cmd-injection：换语法执行回显 ——

CMD_VCANARY = derived_canary("s1:e1:cmd-injection:ip:deadbeef:verify")


async def test_cmd_confirmed_by_alternate_syntax():
    s = ScriptedSend()
    s.on(lambda r: "%7Cecho" in r.url, resp(body=f"<pre>{CMD_VCANARY}</pre>"))  # |echo 执行
    v = await REG.make_verifier("cmd-injection").verify(
        candidate("cmd-injection", url="http://t/exec/?ip=%3Becho+old", param="ip"),
        ctx("cmd-injection", s))
    assert v.result == "confirmed"


async def test_cmd_refuted_by_reflection_only():
    from urllib.parse import parse_qs, urlsplit

    def reflect(r):  # 反射页：回显实际输入 → 每种语法次数相等
        value = parse_qs(urlsplit(r.url).query).get("ip", [""])[0]
        return resp(body=f"<p>{value}</p>")

    s = ScriptedSend()
    s.on("ip=", reflect)
    v = await REG.make_verifier("cmd-injection").verify(
        candidate("cmd-injection", url="http://t/exec/?ip=%3Becho+old", param="ip"),
        ctx("cmd-injection", s))
    assert v.result == "refuted"


# —— file-inclusion：变体路径读取 ——

async def test_fileinc_confirmed_by_variant_path():
    s = ScriptedSend()
    s.on("passwd", resp(body="root:x:0:0:root:/root:/bin/bash"))
    v = await REG.make_verifier("file-inclusion").verify(
        candidate("file-inclusion", url="http://t/fi/?page=..%2F..%2Fetc%2Fpasswd", param="page"),
        ctx("file-inclusion", s))
    assert v.result == "confirmed" and "变体" in (v.note or "")


async def test_fileinc_refuted_when_variant_misses():
    s = ScriptedSend()
    v = await REG.make_verifier("file-inclusion").verify(
        candidate("file-inclusion", url="http://t/fi/?page=..%2F..%2Fetc%2Fpasswd", param="page"),
        ctx("file-inclusion", s))
    assert v.result == "refuted"


# —— file-upload：上传后访问验证 ——

UP_CANARY = derived_canary("s1:file-upload:s1:e3:upload")


async def test_upload_confirmed_by_executing_probe_file():
    s = ScriptedSend()
    s.on(f"hackable/uploads/vh_probe_{UP_CANARY}.php", resp(body=UP_CANARY))
    s.on("upload.php", resp(status=404, body="miss"))
    v = await REG.make_verifier("file-upload").verify(
        candidate("file-upload", url="http://t/upload.php", param="uploaded", entry_id="s1:e3"),
        ctx("file-upload", s))
    assert v.result == "confirmed"
    assert any("hackable/uploads/" in r.url and r.method == "GET" for r in s.requests)


async def test_upload_refuted_when_probe_not_found():
    s = ScriptedSend()
    v = await REG.make_verifier("file-upload").verify(
        candidate("file-upload", url="http://t/upload.php", param="uploaded", entry_id="s1:e3"),
        ctx("file-upload", s))
    assert v.result == "refuted"


# —— sensitive-files：幂等二次确认 ——

async def test_sensitive_confirmed_by_second_fetch():
    s = ScriptedSend()
    s.on(".git/HEAD", resp(body="ref: refs/heads/main"))
    v = await REG.make_verifier("sensitive-files").verify(
        candidate("sensitive-files", url="http://t/.git/HEAD", param=None),
        ctx("sensitive-files", s))
    assert v.result == "confirmed"


async def test_sensitive_refuted_when_gone():
    s = ScriptedSend()
    s.on(".git/HEAD", resp(status=404, body="not found"))
    v = await REG.make_verifier("sensitive-files").verify(
        candidate("sensitive-files", url="http://t/.git/HEAD", param=None),
        ctx("sensitive-files", s))
    assert v.result == "refuted"


async def test_verifiers_never_raise_on_missing_context():
    """无 trigger_request/matched_param 的候选：inconclusive 而非异常。"""
    bare = CandidateFinding(id="x", check_id="sqli-error", entry_id="s1:e1",
                            evidence_id="ev", matched_signal="s", confidence="high")
    for check_id in ("sqli-error", "sqli-blind-time", "xss-reflected", "cmd-injection",
                     "file-inclusion", "file-upload", "sensitive-files"):
        v = await REG.make_verifier(check_id).verify(bare, ctx(check_id, ScriptedSend()))
        assert v.result == "inconclusive", check_id
