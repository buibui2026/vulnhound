"""M4 真机验收（DVWA）：插件面全走查。

- MCP 真机：挂载探测类 stdio server → 信任确认 → 经工具池参与扫描动作
  （trace 有 mcp: initiator 归因）→ 摘除
- Skill 真机：安装 SKILL.md → 索引注入 → load_skill 按需加载生效
- 拔插件回归：无任何 MCP/skill 时 DVWA 竖切片照常 completed
"""

import asyncio
import io
import sys
import zipfile
from pathlib import Path

import httpx
import pytest
from asgi_lifespan import LifespanManager

from vulnhound.api.app import create_app

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(__import__("os").environ.get("VH_LAB") != "1",
                       reason="需要 DVWA 靶场（VH_LAB=1）"),
]
DVWA = "http://localhost:8080/"
PROBE_SERVER = Path(__file__).parents[1] / "mcp" / "probe_server.py"
SKILL_SRC = Path(__file__).parents[1] / "skills" / "fixtures"


@pytest.fixture
async def env(tmp_path):
    app = create_app(tmp_path / "m4.db", http=httpx.AsyncClient(timeout=15.0),
                     skills_dir=tmp_path / "skills")
    lm = LifespanManager(app)
    await lm.__aenter__()
    transport = httpx.ASGITransport(app=lm.app)
    client = httpx.AsyncClient(transport=transport, base_url="http://test")
    try:
        yield client, app.state.runtime, tmp_path
    finally:
        await client.aclose()
        await lm.__aexit__(None, None, None)


async def _dvwa_scan(client, checks=("sensitive-files",)):
    await client.post("/authorizations", json={
        "target_pattern": "http://localhost:8080/*", "allowed_check_ids": "all",
        "expires_at": "2099-01-01T00:00:00", "approved_by": "m4:lab"})
    r = await client.post("/scans", json={"targets": [DVWA], "checks": list(checks)})
    assert r.status_code == 202
    sid = r.json()["scan_id"]
    st = {}
    for _ in range(400):
        st = (await client.get(f"/scans/{sid}")).json()
        if st.get("state") in {"completed", "failed"}:
            break
        await asyncio.sleep(0.25)
    return sid, st


async def test_m4_mcp_probe_participates_on_dvwa(env):
    """验收①：MCP 工具真实参与扫描动作，trace 有 initiator 归因。"""
    client, _, _ = env
    # 信任确认走查：未确认拒绝（422），确认后挂载成功
    denied = await client.post("/mcps", json={
        "name": "prober", "command": [sys.executable, str(PROBE_SERVER)],
        "trusted": False})
    assert denied.status_code == 422
    r = await client.post("/mcps", json={
        "name": "prober", "command": [sys.executable, str(PROBE_SERVER)],
        "trusted": True})
    assert r.status_code == 201 and "http_probe" in r.json()["tools"]

    sid, st = await _dvwa_scan(client)
    assert st["state"] == "completed", st
    tr = (await client.get(f"/scans/{sid}/trace")).json()
    initiators = {t["initiator"] for t in tr["http_traces"]}
    assert "mcp:http_probe" in initiators  # 真机归因：出站经 GateKeeper 留痕
    assert "probe" in initiators  # 核心探测不受插件影响

    d = await client.delete("/mcps/prober")
    assert d.status_code == 200
    assert (await client.get("/mcps")).json() == []


async def test_m4_pluggable_without_plugins(env):
    """验收③：拔掉全部插件，DVWA 竖切照常（负向固化）。"""
    client, _, _ = env
    assert (await client.get("/skills")).json() == []
    assert (await client.get("/mcps")).json() == []
    sid, st = await _dvwa_scan(client)
    assert st["state"] == "completed", st
    tr = (await client.get(f"/scans/{sid}/trace")).json()
    assert not any(t["initiator"].startswith("mcp:") for t in tr["http_traces"])


async def test_m4_skill_install_index_load_on_lab(env):
    """验收②：skill 生效有证据——索引注入 agent 面 + load_skill 全文可用。"""
    client, runtime, _ = env
    # M6 起 POST /skills 为 multipart ZIP 上传（spec §4 #8）——fixtures 打包上传
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for f in SKILL_SRC.rglob("*"):
            if f.is_file():
                zf.write(f, f.relative_to(SKILL_SRC).as_posix())
    r = await client.post("/skills", files={
        "file": ("skill.zip", buf.getvalue(), "application/zip")})
    assert r.status_code == 201, r.text
    assert r.json()["skill"]["name"] == "web-false-positive-patterns"

    lst = (await client.get("/skills")).json()
    meta = next(m for m in lst if m["name"] == "web-false-positive-patterns")
    assert "误报" in meta["description"]  # 索引项携带描述

    # 索引注入 + load_skill 工具在池（agent 消费面）
    assert "web-false-positive-patterns" in runtime.skill_library.index_prompt()
    assert runtime.tool_registry.get("load_skill") is not None
    from vulnhound.contracts.tools import ToolCtx
    result = await runtime.tool_registry.run(
        "load_skill", {"name": "web-false-positive-patterns"},
        ToolCtx(scan_id="m4", initiator="triage"))
    assert result.ok and "WAF 拦截页特征" in result.content  # 全文按需加载生效

    d = await client.delete("/skills/web-false-positive-patterns")
    assert d.status_code == 200
    assert (await client.get("/skills")).json() == []
