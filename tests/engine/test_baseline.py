"""baseline 采集单测：GET 直发；带参 POST 保持表单形态。"""

from tests.engine.helpers import ScriptedSend, resp
from vulnhound.contracts.engine import Entry, Param
from vulnhound.engine.baseline import fetch_baseline


async def test_get_entry_plain_request():
    s = ScriptedSend()
    s.on("http://t/?id=1", resp(body="<html>ok</html>"))
    entry = Entry(
        id="s1:e1", url="http://t/?id=1", method="GET",
        params=[Param(name="id", location="query")], entry_type="url",
    )
    out = await fetch_baseline(entry, s, scan_id="s1")
    assert out.status == 200 and out.body_snippet == "<html>ok</html>"
    (req,) = s.requests
    assert req.initiator == "baseline" and req.scan_id == "s1" and req.body is None


async def test_post_entry_baseline_keeps_form_shape():
    s = ScriptedSend()
    s.on(lambda r: r.method == "POST", resp(body="ok"))
    entry = Entry(
        id="s1:e2", url="http://t/login.php", method="POST",
        params=[Param(name="user", location="form"),
                Param(name="pass", location="form", value="x")],
        entry_type="login",
    )
    await fetch_baseline(entry, s, scan_id="s1")
    (req,) = s.requests
    assert req.content_type == "application/x-www-form-urlencoded"
    assert req.body == "user=&pass=x"
