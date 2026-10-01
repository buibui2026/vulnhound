"""agent-events 端点测试（spec §4 #7）：GET /scans/{id}/agent-events。"""

import httpx
import pytest
from asgi_lifespan import LifespanManager

from vulnhound.api.app import create_app


def _handler(request):
    return httpx.Response(200, text="<html>dvwa</html>")


@pytest.fixture
async def client(tmp_path):
    app = create_app(tmp_path / "t.db", http=httpx.AsyncClient(
        transport=httpx.MockTransport(_handler), timeout=10.0),
        skills_dir=tmp_path / "skills")
    async with LifespanManager(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as c:
            yield c


async def test_agent_events_404(client):
    resp = await client.get("/scans/nonexistent/agent-events")
    assert resp.status_code == 404
    assert resp.json()["error"] == "ScanNotFound"


async def test_agent_events_empty_for_scan_without_events(client):
    r = await client.post("/scans", json={"targets": ["http://t/"]})
    sid = r.json()["scan_id"]
    resp = await client.get(f"/scans/{sid}/agent-events")
    assert resp.status_code == 200
    assert resp.json() == []


async def test_agent_events_roundtrip_and_role_filter(tmp_path):
    """端到端：AgentSession(event_sink=store.append_agent_event) → 端点读回。"""
    from vulnhound.agents.roles import load_roles
    from vulnhound.agents.session import AgentSession
    from vulnhound.contracts.agent_io import TriageOutput
    from vulnhound.contracts.llm import LLMResponse, Usage
    from vulnhound.contracts.tools import Permission, ToolResult
    from vulnhound.tools.registry import ToolRegistry

    class FakeLLM:
        async def complete(self, messages, *, tools=None, model=None, max_tokens=None):
            return LLMResponse(content='{"finding_id": "f1", "verdict": "confirmed",'
                                       ' "reason": "回显确证"}',
                               finish_reason="stop",
                               usage=Usage(prompt_tokens=7, completion_tokens=3))

    class GetFindingsStub:
        name = "get_findings"
        description = "读 finding"
        permission = Permission.SAFE

        def __init__(self):
            self.parameters = {"type": "object", "properties": {}, "required": []}

        async def run(self, args, ctx):
            return ToolResult(ok=True, content="[]")

    from tests.agents.test_session import _triage_task
    from vulnhound.contracts.service_io import StartScanRequest

    db = tmp_path / "flow.db"
    app = create_app(db, http=httpx.AsyncClient(
        transport=httpx.MockTransport(_handler), timeout=10.0),
        skills_dir=tmp_path / "skills")
    async with LifespanManager(app):
        store = app.state.runtime.store
        ref = await app.state.scan_service.start_scan(
            StartScanRequest(targets=["http://t/"]))
        sid = ref.scan_id

        reg = ToolRegistry()
        reg.register(GetFindingsStub())
        session = AgentSession(scan_id=sid, llm=FakeLLM(), registry=reg,
                               skills_index=None,
                               event_sink=store.append_agent_event)
        result = await session.run(load_roles()["triage"], _triage_task(), TriageOutput)
        assert result.degraded is False

        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as c:
            resp = await c.get(f"/scans/{sid}/agent-events")
            assert resp.status_code == 200
            events = resp.json()
            assert [e["event_type"] for e in events] == [
                "task_start", "llm_call", "output", "done"]
            assert [e["seq"] for e in events] == [1, 2, 3, 4]
            assert all(e["role"] == "triage" and e["scan_id"] == sid for e in events)
            assert all(e["id"] and e["ts"] for e in events)
            assert events[0]["payload"]["task_json"]["finding"]["id"] == "f1"  # 任务全文入库
            assert events[1]["payload"]["decision"] == "text"
            assert events[2]["payload"]["schema_valid"] is True
            assert events[3]["payload"] == {
                "total_turns": 1, "total_tokens": 10, "total_tools": 0}

            # role 过滤：无该角色事件 → 空列表
            only = await c.get(f"/scans/{sid}/agent-events", params={"role": "recon"})
            assert only.status_code == 200 and only.json() == []
            triage = await c.get(f"/scans/{sid}/agent-events", params={"role": "triage"})
            assert [e["seq"] for e in triage.json()] == [1, 2, 3, 4]
