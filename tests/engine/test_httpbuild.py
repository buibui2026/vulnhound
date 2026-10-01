"""共享层单测：canary 确定性、query 注入保留、表单编码、multipart 结构、适用过滤。"""

from tests.engine.helpers import ScriptedSend
from vulnhound.contracts.engine import Entry, Param
from vulnhound.contracts.protocols import EngineCtx
from vulnhound.contracts.vulndb import CheckDef
from vulnhound.engine.httpbuild import (
    FORM_CT,
    derived_canary,
    form_fields,
    inject_for_entry,
    injectable_params,
    multipart_request,
    set_query_param,
)


def _check(**kw) -> CheckDef:
    base: dict = {
        "id": "x-check", "name": "x", "severity": "low",
        "applies_to": ["query_param", "form_field"],
        "payloads": ["p"], "detector": "d.D", "verifier": "v.V", "remediation": "r",
    }
    base.update(kw)
    return CheckDef(**base)


def _ctx() -> EngineCtx:
    return EngineCtx(scan_id="s1", check=_check(), send=ScriptedSend())


def test_derived_canary_deterministic_and_alnum():
    assert derived_canary("seed") == derived_canary("seed")
    assert derived_canary("a") != derived_canary("b")
    assert derived_canary("s").startswith("vh")
    assert derived_canary("s").isalnum()  # 无害 canary：纯字母数字


def test_set_query_param_replaces_target_preserves_others():
    url = "http://t/sqli.php?id=1&Submit=Submit"
    out = set_query_param(url, "id", "1'")
    assert "Submit=Submit" in out and "id=1%27" in out
    appended = set_query_param("http://t/a.php", "q", "x y")
    assert appended == "http://t/a.php?q=x+y"


def test_inject_query_entry_keeps_method_and_attribution():
    entry = Entry(
        id="s1:e1", url="http://t/sqli.php?id=1&Submit=Submit", method="GET",
        params=[Param(name="id", location="query"), Param(name="Submit", location="query")],
        entry_type="url",
    )
    req = inject_for_entry(_ctx(), entry, entry.params[0], "1'")
    assert req.method == "GET" and req.check_id == "x-check"
    assert req.initiator == "detector:x-check" and req.scan_id == "s1"
    assert "Submit=Submit" in req.url and req.body is None


def test_inject_form_post_builds_urlencoded_body():
    entry = Entry(
        id="s1:e2", url="http://t/exec.php", method="POST",
        params=[
            Param(name="ip", location="form"),
            Param(name="Submit", location="form", value="Submit"),
            Param(name="f", location="form", value_type="file"),
        ],
        entry_type="form",
    )
    req = inject_for_entry(_ctx(), entry, entry.params[0], ";echo hi")
    assert req.content_type == FORM_CT
    assert "ip=%3Becho+hi" in (req.body or "")
    assert "Submit=Submit" in (req.body or "")  # 其余字段默认值如实保留
    assert "f=" not in (req.body or "")  # 文件字段不进 urlencoded


def test_multipart_request_shape():
    entry = Entry(
        id="s1:e3", url="http://t/upload.php", method="POST",
        params=[Param(name="MAX_FILE_SIZE", location="form", value="1048576"),
                Param(name="uploaded", location="form", value_type="file")],
        entry_type="upload",
    )
    req = multipart_request(
        _ctx(), entry, filename="vh_probe_x.php", content="<?php echo 'c'; ?>",
        file_field="uploaded",
    )
    assert req.content_type and req.content_type.startswith("multipart/form-data; boundary=")
    body = req.body or ""
    assert 'name="MAX_FILE_SIZE"' in body and "1048576" in body
    assert 'name="uploaded"; filename="vh_probe_x.php"' in body
    assert body.endswith("\r\n") and "--\r\n" in body


def test_injectable_params_respects_applies_to():
    entry = Entry(
        id="s1:e4", url="http://t/", method="GET", entry_type="url",
        params=[Param(name="q", location="query"),
                Param(name="f", location="form"),
                Param(name="h", location="header")],
    )
    assert [p.name for p in injectable_params(entry, ["query_param"])] == ["q"]
    assert [p.name for p in injectable_params(entry, ["form_field"])] == ["f"]
    assert [p.name for p in injectable_params(entry, ["query_param", "form_field"])] == ["q", "f"]


def test_form_fields_defaults_and_override():
    params = [Param(name="a", location="form"), Param(name="b", location="form", value="2")]
    assert form_fields(params) == [("a", ""), ("b", "2")]
    assert form_fields(params, override={"a": "x"}) == [("a", "x"), ("b", "2")]
