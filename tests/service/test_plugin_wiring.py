"""M4 插件装配测试（mock http，非真机）：

- MCP 探测类工具经 aux_probe 真实参与扫描动作（trace 有 mcp: initiator 归因）
- skill 索引注入 + 强制挂载对 agent system prompt 生效（FakeLLM 证据）
- 拔掉全部插件扫描照常（负向固化）
"""

import asyncio
import io
import json
import sys
import zipfile
from pathlib import Path

import httpx
import pytest
from asgi_lifespan import LifespanManager

from vulnhound.agents.roles import load_roles
from vulnhound.agents.session import AgentSession
from vulnhound.api.app import create_app
from vulnhound.contracts.llm import LLMResponse, Usage

PROBE_SERVER = Path(__file__).parents[1] / "mcp" / "probe_server.py"
SKILL_SRC = Path(__file__).parents[1] / "skills" / "fixtures"


def _zip_dir(src: Path) -> bytes:
    """把技能目录树打包成 ZIP 字节流（POST /skills 的 multipart 载荷）。"""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for p in sorted(src.rglob("*")):
            if p.is_file():
                zf.write(p, p.relative_to(src).as_posix())
    return buf.getvalue()


def _handler(request):
    return httpx.Response(200, text="<html>dvwa</html>")


@pytest.fixture
async def env(tmp_path):
    """返回 (client, runtime_holder, tmp_path)；runtime 挂在 app.state。"""
    app = create_app(tmp_path / "m4.db", http=httpx.AsyncClient(
        transport=httpx.MockTransport(_handler), timeout=10.0),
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


async def _complete_scan(client, target="http://t/"):
    await client.post("/authorizations", json={
        "target_pattern": target + "*", "allowed_check_ids": "all",
        "expires_at": "2099-01-01T00:00:00", "approved_by": "m4:test"})
    r = await client.post("/scans", json={"targets": [target]})
    sid = r.json()["scan_id"]
    st = {}
    for _ in range(100):
        st = (await client.get(f"/scans/{sid}")).json()
        if st.get("state") in {"completed", "failed"}:
            break
        await asyncio.sleep(0.02)
    return sid, st


async def test_mcp_aux_probe_participates_with_trace_attribution(env):
    """任务③：MCP 工具经工具池参与扫描动作，trace 有 mcp: initiator 归因。"""
    client, _, _ = env
    r = await client.post("/mcps", json={
        "name": "prober", "command": [sys.executable, str(PROBE_SERVER)],
        "trusted": True})
    assert r.status_code == 201 and "http_probe" in r.json()["tools"]

    sid, st = await _complete_scan(client)
    assert st["state"] == "completed", st
    tr = (await client.get(f"/scans/{sid}/trace")).json()
    initiators = {t["initiator"] for t in tr["http_traces"]}
    assert "mcp:http_probe" in initiators  # 归因：出站经 GateKeeper 留痕
    assert "probe" in initiators  # 核心 RECON 探测不受插件影响


async def test_no_plugins_scan_still_completes(env):
    """任务⑥：无任何 MCP/skill 时竖切照常（拔插件回归固化）。"""
    client, _, _ = env
    assert (await client.get("/skills")).json() == []
    assert (await client.get("/mcps")).json() == []
    sid, st = await _complete_scan(client)
    assert st["state"] == "completed", st
    tr = (await client.get(f"/scans/{sid}/trace")).json()
    assert {t["initiator"] for t in tr["http_traces"]} >= {"probe"}
    assert not any(t["initiator"].startswith("mcp:") for t in tr["http_traces"])


async def test_skill_index_and_forced_mount_reach_agent_prompt(env):
    """任务④：技能索引注入 system prompt + 强制挂载全文 + load_skill 进工具池。"""
    client, runtime, _ = env
    r = await client.post("/skills", files={
        "file": ("skill.zip", _zip_dir(SKILL_SRC), "application/zip")})
    assert r.status_code == 201
    assert r.json()["skill"]["name"] == "web-false-positive-patterns"

    class _RecLLM:
        def __init__(self):
            self.seen_system: list[str] = []
            self.seen_tools: list[list[dict] | None] = []

        async def complete(self, messages, *, tools=None, model=None, max_tokens=None):
            self.seen_system.append(messages[0].content)
            self.seen_tools.append(tools)
            return LLMResponse(content=json.dumps({
                "finding_id": "f1", "verdict": "needs_review", "reason": "WAF 拦截页"}),
                finish_reason="stop", usage=Usage(prompt_tokens=5, completion_tokens=5))

    llm = _RecLLM()
    role = load_roles()["triage"].model_copy(
        update={"forced_skills": ["web-false-positive-patterns"]})
    lib = runtime.skill_library

    async def _loader(name):
        return lib.load(name)

    session = AgentSession(
        scan_id="s1", llm=llm,  # type: ignore[arg-type]
        registry=runtime.tool_registry,
        skills_index=lib.index_prompt(), skill_loader=_loader)
    from vulnhound.contracts.agent_io import TriageOutput, TriageTask
    from vulnhound.contracts.engine import BaselineResponse
    from vulnhound.contracts.results import Finding
    result = await session.run(role, TriageTask(
        scan_id="s1",
        finding=Finding(id="f1", scan_id="s1", check_id="sensitive-files",
                        entry_id="s1:e1", severity="low", status="verified"),
        baseline=BaselineResponse(status=200, elapsed_ms=1.0,
                                  body_digest="d", body_snippet="s"),
        trace_digest="GET 200 12ms"), TriageOutput)
    assert not result.degraded

    system = llm.seen_system[0]
    assert "web-false-positive-patterns" in system  # 索引注入
    assert "强制技能：web-false-positive-patterns" in system  # 全文强制挂载
    assert "WAF 拦截页特征" in system  # 全文正文真实进入 prompt
    tool_names = {t["function"]["name"] for t in (llm.seen_tools[0] or [])}
    assert "load_skill" in tool_names  # 按需加载工具在池（角色白名单内）
