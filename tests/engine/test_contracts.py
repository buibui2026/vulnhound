"""七检测器 ×七验证器 的接缝契约测试（tests/contracts/bases.py 的实现方继承）。

MVP 七件套全量过同一套契约——未来任意第三方检测器过同一关（§共享契约测试）。
"""

from urllib.parse import parse_qs, urlsplit

from tests.engine.contract_cases import REG, DetectorCases, VerifierCases, ctx_for
from tests.engine.helpers import ScriptedSend, resp
from vulnhound.contracts.authz import OutboundRequest
from vulnhound.contracts.engine import CandidateFinding, Entry, Param
from vulnhound.engine.httpbuild import derived_canary

MYSQL_ERR = "You have an error in your SQL syntax"
PASSWD = "root:x:0:0:root:/root:/bin/bash"


def qentry(check_entry="s1:e1", url="http://t/sqli/?id=1", name="id") -> Entry:
    return Entry(
        id=check_entry, url=url, method="GET",
        params=[Param(name=name, location="query")], entry_type="url",
    )


def upload_entry() -> Entry:
    return Entry(
        id="s1:e3", url="http://t/upload.php", method="POST",
        params=[Param(name="MAX_FILE_SIZE", location="form", value="1048576"),
                Param(name="uploaded", location="form", value_type="file")],
        entry_type="upload",
    )


def candidate(
    check_id: str, *, url="http://t/sqli/?id=1%27&Submit=Submit", param="id",
    entry_id="s1:e1", payload="1'",
) -> CandidateFinding:
    cid = f"{entry_id}:{check_id}:{param or '-'}:{payload[:8]}"
    return CandidateFinding(
        id=cid, check_id=check_id, entry_id=entry_id, evidence_id=f"{cid}:ev0",
        matched_signal="contract-test", confidence="high",
        trigger_request=OutboundRequest(
            url=url, method="GET", check_id=check_id,
            initiator=f"detector:{check_id}", scan_id="s1",
        ),
        matched_param=param,
    )


def qvalue(url: str, name: str) -> str:
    return parse_qs(urlsplit(url).query).get(name, [""])[0]


# ============ 检测器契约 ×7 ============


class TestSqliErrorDetectorContract(DetectorCases):
    def make_sut(self):
        return REG.make_detector("sqli-error")

    def make_hit(self):
        s = ScriptedSend()
        s.on("id=", resp(body=MYSQL_ERR))
        return qentry(), resp(body="<html>ID: 1</html>"), ctx_for("sqli-error", s)


class TestSqliBlindTimeDetectorContract(DetectorCases):
    def make_sut(self):
        return REG.make_detector("sqli-blind-time")

    def make_hit(self):
        s = ScriptedSend()
        s.on("SLEEP", resp(body="<html>ID: 1</html>", elapsed_ms=5200))
        s.on("BENCHMARK", resp(body="<html>ID: 1</html>", elapsed_ms=5200))
        s.on("WAITFOR", resp(body="<html>ID: 1</html>", elapsed_ms=5200))
        return qentry(), resp(elapsed_ms=80.0), ctx_for("sqli-blind-time", s)


class TestXssReflectedDetectorContract(DetectorCases):
    def make_sut(self):
        return REG.make_detector("xss-reflected")

    def make_hit(self):
        canary = derived_canary("s1:xss-reflected:s1:e1:name")
        s = ScriptedSend()
        s.on("name=", resp(body=f"<p>Hello {canary}</p>"))
        entry = qentry(url="http://t/xss/?name=a", name="name")
        return entry, resp(body="<p>Hello a</p>"), ctx_for("xss-reflected", s)


class TestCmdInjectionDetectorContract(DetectorCases):
    def make_sut(self):
        return REG.make_detector("cmd-injection")

    def make_hit(self):
        canary = derived_canary("s1:cmd-injection:s1:e1:ip")
        s = ScriptedSend()
        s.on("ip=", resp(body=f"<pre>PING 64 bytes\n{canary}</pre>"))
        entry = qentry(url="http://t/exec/?ip=127.0.0.1", name="ip")
        return entry, resp(body="<pre>PING ok</pre>"), ctx_for("cmd-injection", s)


class TestFileInclusionDetectorContract(DetectorCases):
    def make_sut(self):
        return REG.make_detector("file-inclusion")

    def make_hit(self):
        s = ScriptedSend()
        s.on("passwd", resp(body=PASSWD))
        entry = qentry(url="http://t/fi/?page=include.php", name="page")
        return entry, resp(body="<html>include</html>"), ctx_for("file-inclusion", s)


class TestFileUploadDetectorContract(DetectorCases):
    def make_sut(self):
        return REG.make_detector("file-upload")

    def make_hit(self):
        canary = derived_canary("s1:file-upload:s1:e3:upload")
        s = ScriptedSend()
        s.on("upload.php", resp(body=f"<pre>uploads/vh_probe_{canary}.php uploaded</pre>"))
        return upload_entry(), resp(body="<html>upload form</html>"), ctx_for("file-upload", s)


class TestSensitiveFilesDetectorContract(DetectorCases):
    def make_sut(self):
        return REG.make_detector("sensitive-files")

    def make_hit(self):
        s = ScriptedSend()
        s.on(".git/HEAD", resp(body="ref: refs/heads/main"))
        entry = Entry(id="s1:e9", url="http://t/", method="GET", entry_type="url")
        return entry, resp(status=302, body=""), ctx_for("sensitive-files", s)


# ============ 验证器契约 ×7 ============


class TestSqliErrorVerifierContract(VerifierCases):
    def make_sut(self):
        return REG.make_verifier("sqli-error")

    def make_candidate(self):
        return candidate("sqli-error")

    def make_confirm_send(self):
        s = ScriptedSend()
        s.on(lambda r: r.url.endswith("%3D%271"), resp(body="<html>ID: 1</html>"))
        s.on(lambda r: r.url.endswith("%3D%272"), resp(body="<html>ID: </html>"))
        s.on("id=", resp(body=MYSQL_ERR))
        return s


class TestSqliBlindTimeVerifierContract(VerifierCases):
    def make_sut(self):
        return REG.make_verifier("sqli-blind-time")

    def make_candidate(self):
        return candidate("sqli-blind-time", url="http://t/sqli/?id=1%27+AND+SLEEP%285%29--+-")

    def make_confirm_send(self):
        s = ScriptedSend()
        s.on("SLEEP", resp(body="<html>ID: 1</html>", elapsed_ms=5200))
        return s

    def test_time_based_majority_by_replay(self):
        """契约 §2 原语义：时间型必须重放 ≥2 次多数决——单次抖动不改变结论。"""
        import asyncio

        calls: list = []

        async def flaky_send(req):  # 重放 1 快 1 慢：多数决应仍 confirmed
            calls.append(req)
            elapsed = 5200.0 if len(calls) % 2 == 1 else 80.0
            return resp(body="<html>ID: 1</html>", elapsed_ms=elapsed)

        v = asyncio.run(self.make_sut().verify(
            self.make_candidate(), ctx_for("sqli-blind-time", flaky_send)))
        assert v.result == "confirmed" and len(calls) == 2  # 恰好重放 2 次且多数决成立


class TestXssReflectedVerifierContract(VerifierCases):
    def make_sut(self):
        return REG.make_verifier("xss-reflected")

    def make_candidate(self):
        return candidate("xss-reflected", url="http://t/xss/?name=a", param="name")

    def make_confirm_send(self):
        # 验证器 canary 种子 = candidate.id + ":verify"（与实现保持同一派生规则）
        vcanary = derived_canary(f"{self.make_candidate().id}:verify")
        s = ScriptedSend()
        s.on("name=", resp(body=f"<p><b>{vcanary}</b></p>"))
        return s


class TestCmdInjectionVerifierContract(VerifierCases):
    def make_sut(self):
        return REG.make_verifier("cmd-injection")

    def make_candidate(self):
        return candidate(
            "cmd-injection", url="http://t/exec/?ip=%3Becho+vhdeadbeef", param="ip",
            payload=";echo vhdeadbeef",
        )

    def make_confirm_send(self):
        vcanary = derived_canary(f"{self.make_candidate().id}:verify")
        s = ScriptedSend()
        # 执行语义：body 含 canary 输出、不含完整 payload（与反射页区分）
        s.on("ip=", resp(body=f"<pre>PING ok\n{vcanary}</pre>"))
        return s


class TestFileInclusionVerifierContract(VerifierCases):
    def make_sut(self):
        return REG.make_verifier("file-inclusion")

    def make_candidate(self):
        return candidate(
            "file-inclusion",
            url="http://t/fi/?page=..%2F..%2F..%2F..%2Fetc%2Fpasswd", param="page",
        )

    def make_confirm_send(self):
        s = ScriptedSend()
        s.on("passwd", resp(body=PASSWD))
        return s


class TestFileUploadVerifierContract(VerifierCases):
    def make_sut(self):
        return REG.make_verifier("file-upload")

    def make_candidate(self):
        return candidate(
            "file-upload", url="http://t/upload.php", param="uploaded", entry_id="s1:e3",
        )

    def make_confirm_send(self):
        canary = derived_canary("s1:file-upload:s1:e3:upload")
        s = ScriptedSend()
        s.on(f"hackable/uploads/vh_probe_{canary}.php", resp(body=canary))
        return s


class TestSensitiveFilesVerifierContract(VerifierCases):
    def make_sut(self):
        return REG.make_verifier("sensitive-files")

    def make_candidate(self):
        return candidate("sensitive-files", url="http://t/.git/HEAD", param=None)

    def make_confirm_send(self):
        s = ScriptedSend()
        s.on(".git/HEAD", resp(body="ref: refs/heads/main"))
        return s
