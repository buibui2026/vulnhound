"""AgentSession 结构化事件发射测试（M6 §6：agent_events 五类事件）。

event_sink 与 trace_sink 并存：agent_traces 行为不变（向后兼容），
新事件按 task_start/llm_call/tool_call/output/done 五类发射、seq 递增。
"""

import json

from tests.agents.test_session import FakeLLM, GetFindingsStub, _triage_task
from vulnhound.agents.roles import load_roles
from vulnhound.agents.session import AgentSession
from vulnhound.contracts.agent_io import TriageOutput
from vulnhound.contracts.llm import LLMResponse, ToolCall, Usage
from vulnhound.tools.registry import ToolRegistry

VALID_TRIAGE = {"finding_id": "f1", "verdict": "false_positive", "reason": "WAF 拦截页"}


class EventRecorder:
    """记录 (scan_id, role, seq, event_type, payload) 五元组——签名对齐
    Store.append_agent_event，可直接作为 event_sink 接线。"""

    def __init__(self):
        self.calls: list[tuple] = []

    async def __call__(self, scan_id, role, seq, event_type, payload):
        self.calls.append((scan_id, role, seq, event_type, payload))

    def of(self, event_type: str) -> list[tuple]:
        return [c for c in self.calls if c[3] == event_type]


def _session(llm, *, role_name="triage"):
    reg = ToolRegistry()
    reg.register(GetFindingsStub())
    events = EventRecorder()
    session = AgentSession(scan_id="s1", llm=llm, registry=reg,
                           skills_index=None, event_sink=events)
    return session, events, load_roles()[role_name]


def _text(content):
    return LLMResponse(content=content, finish_reason="stop",
                       usage=Usage(prompt_tokens=10, completion_tokens=5))


def _tool_call(call_id, name, args):
    return LLMResponse(content=None, finish_reason="tool_calls",
                       tool_calls=[ToolCall(id=call_id, name=name,
                                            arguments=json.dumps(args))],
                       usage=Usage(prompt_tokens=10, completion_tokens=5))


async def test_five_event_types_emitted_in_order():
    llm = FakeLLM([
        _tool_call("c1", "get_findings", {"scan_id": "s1"}),
        _text(json.dumps(VALID_TRIAGE, ensure_ascii=False)),
    ])
    session, events, role = _session(llm)
    result = await session.run(role, _triage_task(), TriageOutput)

    assert result.degraded is False
    types = [c[3] for c in events.calls]
    # task_start → llm_call → tool_call → llm_call → output → done
    assert types == ["task_start", "llm_call", "tool_call", "llm_call", "output", "done"]
    # seq 在同一 scan+role 内严格递增
    seqs = [c[2] for c in events.calls]
    assert seqs == sorted(set(seqs)) and len(seqs) == 6
    # 每条都带 scan_id 与 role
    assert all(c[0] == "s1" and c[1] == "triage" for c in events.calls)


async def test_event_payloads_carry_details():
    llm = FakeLLM([
        _tool_call("c1", "get_findings", {"scan_id": "s1"}),
        _text(json.dumps(VALID_TRIAGE, ensure_ascii=False)),
    ])
    session, events, role = _session(llm)
    await session.run(role, _triage_task(), TriageOutput)

    start = events.of("task_start")[0][4]
    assert start["task_json"]["scan_id"] == "s1"  # 任务全文

    llm_calls = events.of("llm_call")
    assert llm_calls[0][4]["turn"] == 1
    assert llm_calls[0][4]["tokens_in"] == 10 and llm_calls[0][4]["tokens_out"] == 5
    assert llm_calls[0][4]["decision"] == "tool_calls"
    assert llm_calls[0][4]["message_digest"]
    assert llm_calls[1][4]["turn"] == 2 and llm_calls[1][4]["decision"] == "text"

    tool = events.of("tool_call")[0][4]
    assert tool["tool_name"] == "get_findings"
    assert tool["permission"] == "safe"  # Permission 枚举序列化为值
    assert json.loads(tool["args_json"]) == {"scan_id": "s1"}
    assert tool["result_json"] == "[]"

    output = events.of("output")[0][4]
    assert output["schema_valid"] is True
    assert output["output_json"]["verdict"] == "false_positive"

    done = events.of("done")[0][4]
    assert done == {"total_turns": 2, "total_tokens": 30, "total_tools": 1}


async def test_degraded_run_still_emits_start_and_done():
    session, events, role = _session(None)  # 未配置 LLM → 立即降级
    result = await session.run(role, _triage_task(), TriageOutput)
    assert result.degraded is True
    types = [c[3] for c in events.calls]
    assert types == ["task_start", "done"]  # 无 LLM 轮次：只有首尾
    assert events.of("done")[0][4] == {
        "total_turns": 0, "total_tokens": 0, "total_tools": 0}


async def test_no_event_sink_keeps_existing_behavior():
    """event_sink 缺省 None：行为与改动前一致（向后兼容，不炸）。"""
    reg = ToolRegistry()
    reg.register(GetFindingsStub())
    session = AgentSession(scan_id="s1", llm=FakeLLM(
        [_text(json.dumps(VALID_TRIAGE))]), registry=reg, skills_index=None)
    role = load_roles()["triage"]
    result = await session.run(role, _triage_task(), TriageOutput)
    assert result.degraded is False


async def test_seq_continues_across_roles_in_same_session():
    """同一 session 多角色：各角色 seq 独立递增（store 端按 role 分组）。"""
    from tests.agents.test_session import _recon_task
    from vulnhound.contracts.agent_io import ReconOutput

    llm = FakeLLM([_text("{}")])  # recon 输出会被 schema 校验或降级，均走完循环
    session, events, _ = _session(llm, role_name="recon")
    triage = load_roles()["triage"]
    recon = load_roles()["recon"]
    await session.run(triage, _triage_task(), TriageOutput)
    await session.run(recon, _recon_task(), ReconOutput)

    triage_seqs = [c[2] for c in events.calls if c[1] == "triage"]
    recon_seqs = [c[2] for c in events.calls if c[1] == "recon"]
    assert triage_seqs == sorted(set(triage_seqs)) and triage_seqs
    assert recon_seqs == sorted(set(recon_seqs)) and recon_seqs[0] == 1
