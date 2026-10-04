"""AgentSession 循环测试：工具回路、schema 重试、预算熔断、降级、trace、白名单。"""

import json

from vulnhound.agents.roles import load_roles
from vulnhound.agents.session import AgentSession
from vulnhound.contracts.agent_io import TriageOutput
from vulnhound.contracts.errors import LLMUnavailable
from vulnhound.contracts.llm import LLMMessage, LLMResponse, ToolCall, Usage
from vulnhound.contracts.rows import AgentTraceRow
from vulnhound.contracts.tools import Permission, ToolResult
from vulnhound.tools.registry import ToolRegistry

VALID_TRIAGE = {"finding_id": "f1", "verdict": "false_positive", "reason": "WAF 拦截页"}


def _text(content):
    return LLMResponse(content=content, finish_reason="stop",
                       usage=Usage(prompt_tokens=10, completion_tokens=5))


def _tool_call(call_id, name, args):
    return LLMResponse(content=None, finish_reason="tool_calls",
                       tool_calls=[ToolCall(id=call_id, name=name, arguments=json.dumps(args))],
                       usage=Usage(prompt_tokens=10, completion_tokens=5))


class FakeLLM:
    """脚本化 LLM：按序出队响应；记录每次收到的 messages/tools/max_tokens。"""

    def __init__(self, responses):
        self._responses = list(responses)
        self.calls: list[tuple[list[LLMMessage], list[dict] | None, int | None]] = []

    async def complete(self, messages, *, tools=None, model=None, max_tokens=None):
        self.calls.append((list(messages), tools, max_tokens))
        if not self._responses:
            raise LLMUnavailable("脚本耗尽")
        return self._responses.pop(0)


class GetFindingsStub:
    name = "get_findings"
    description = "读 finding"
    permission = Permission.SAFE

    def __init__(self):
        self.calls: list[dict] = []
        self.parameters = {"type": "object",
                           "properties": {"scan_id": {"type": "string"}},
                           "required": ["scan_id"]}

    async def run(self, args, ctx):
        self.calls.append(dict(args, initiator=ctx.initiator))
        return ToolResult(ok=True, content="[]")


class _Sink:
    def __init__(self):
        self.rows: list[AgentTraceRow] = []

    async def __call__(self, row: AgentTraceRow) -> None:
        self.rows.append(row)


def _session(llm, *, role=None):
    reg = ToolRegistry()
    stub = GetFindingsStub()
    reg.register(stub)
    sink = _Sink()
    session = AgentSession(scan_id="s1", llm=llm, registry=reg,
                           skills_index=None, trace_sink=sink)
    return session, sink, (role or load_roles()["triage"]), stub


async def test_happy_path_tool_roundtrip_then_json():
    llm = FakeLLM([
        _tool_call("c1", "get_findings", {"scan_id": "s1"}),
        _text(json.dumps(VALID_TRIAGE, ensure_ascii=False)),
    ])
    session, sink, role, stub = _session(llm)
    result = await session.run(role, _triage_task(), TriageOutput)

    assert result.degraded is False
    assert result.output == TriageOutput(**VALID_TRIAGE)
    # 工具以正确归因执行
    assert stub.calls[0]["initiator"] == "triage"
    # 第二轮 LLM 收到工具结果消息
    msgs2 = llm.calls[1][0]
    assert msgs2[-1].role == "tool" and msgs2[-1].tool_call_id == "c1"
    # 每次 LLM 调用各落一行 trace（03 运行时契约：行为可审计）
    assert len(sink.rows) == 2
    first, final = sink.rows
    assert first.role == "triage" and first.scan_id == "s1"
    assert first.tool_calls == ["get_findings"] and first.tokens_in == 10
    assert final.tool_calls == [] and final.output_digest  # 末行携带输出摘要
    # 每轮向 LLM 传剩余 token 预算（协议 max_tokens 参数）
    assert llm.calls[0][2] == role.max_tokens
    assert llm.calls[1][2] == role.max_tokens - 15


async def test_invalid_json_retries_once_with_feedback():
    llm = FakeLLM([
        _text("这不是 JSON"),
        _text(json.dumps(VALID_TRIAGE)),
    ])
    session, _, role, _stub = _session(llm)
    result = await session.run(role, _triage_task(), TriageOutput)
    assert result.degraded is False and result.output.verdict == "false_positive"
    # 重试前回填了错误反馈
    feedback = llm.calls[1][0][-1]
    assert feedback.role == "user" and "JSON" in feedback.content


async def test_invalid_json_twice_degrades():
    llm = FakeLLM([_text("垃圾"), _text("还是垃圾")])
    session, _, role, _stub = _session(llm)
    result = await session.run(role, _triage_task(), TriageOutput)
    assert result.degraded is True
    assert result.output.verdict == "needs_review"  # triage 降级硬规则
    assert result.output.reason == "LLM 降级"


async def test_schema_violation_retries_once_then_degrades():
    bad = {"finding_id": "f1", "verdict": "maybe", "reason": "x"}
    llm = FakeLLM([
        _text(json.dumps(bad)),
        _text(json.dumps(bad)),
    ])
    session, _, role, _stub = _session(llm)
    result = await session.run(role, _triage_task(), TriageOutput)
    assert result.degraded is True and result.output.verdict == "needs_review"


async def test_max_turns_budget_trips_degrade():
    llm = FakeLLM([_tool_call(f"c{i}", "get_findings", {"scan_id": "s1"})
                   for i in range(50)])
    session, _, role, _stub = _session(llm)
    result = await session.run(role, _triage_task(), TriageOutput)
    assert result.degraded is True and "turns" in (result.reason or "")


async def test_llm_unavailable_degrades_without_raise():
    class DeadLLM:
        async def complete(self, *a, **kw):
            raise LLMUnavailable("服务不可用")

    session, _, role, _stub = _session(DeadLLM())
    result = await session.run(role, _triage_task(), TriageOutput)
    assert result.degraded is True and result.output.verdict == "needs_review"


async def test_no_llm_config_degrades_immediately():
    session, _, role, _stub = _session(None)
    result = await session.run(role, _triage_task(), TriageOutput)
    assert result.degraded is True and result.reason and llm_never_called(session)


def llm_never_called(session) -> bool:
    return session._llm is None  # 显式降级路径：不构造任何 LLM 调用


async def test_tool_outside_whitelist_denied_not_run():
    llm = FakeLLM([
        _tool_call("c1", "get_findings", {"scan_id": "s1"}),
        _tool_call("c2", "run_check", {"check_id": "sqli", "entry_id": "s1:e1"}),  # 不在 triage 白名单
        _text(json.dumps(VALID_TRIAGE)),
    ])
    session, _, role, _stub = _session(llm)
    result = await session.run(role, _triage_task(), TriageOutput)
    assert result.degraded is False
    # 白名单外的调用以错误结果回填 LLM，而非执行
    msgs = llm.calls[2][0]
    denied = [m for m in msgs if m.role == "tool" and m.tool_call_id == "c2"]
    assert denied and "白名单" in (denied[0].content or "")


async def test_tool_args_not_json_returns_schema_error_to_llm():
    bad_call = LLMResponse(content=None, finish_reason="tool_calls",
                           tool_calls=[ToolCall(id="c1", name="get_findings",
                                                arguments="不是json")],
                           usage=Usage(prompt_tokens=1, completion_tokens=1))
    llm = FakeLLM([bad_call, _text(json.dumps(VALID_TRIAGE))])
    session, _, role, _stub = _session(llm)
    result = await session.run(role, _triage_task(), TriageOutput)
    assert result.degraded is False
    msgs = llm.calls[1][0]
    assert msgs[-1].role == "tool" and msgs[-1].tool_call_id == "c1"
    assert _stub.calls == []  # 参数非 JSON：schema 拦截，工具未执行


async def test_report_role_degrades_to_empty_sections():
    from vulnhound.contracts.agent_io import ReportOutput

    llm = FakeLLM([])
    session, _, _, _stub = _session(llm)
    role = load_roles()["report"]
    result = await session.run(role, _report_task(), ReportOutput)
    assert result.degraded is True and result.output.sections == []


async def test_attack_role_degrade_is_none():
    from vulnhound.contracts.agent_io import AttackOutput

    session, _, _, _stub = _session(None)
    role = load_roles()["attack"]
    result = await session.run(role, _attack_task(), AttackOutput)
    assert result.degraded is True and result.output is None  # 降级=不启用


async def test_recon_role_degrades_to_empty_decisions():
    from vulnhound.contracts.agent_io import ReconOutput

    session, _, _, _stub = _session(None)
    role = load_roles()["recon"]
    result = await session.run(role, _recon_task(), ReconOutput)
    assert result.degraded is True
    assert result.output.decisions == [] and result.output.login_plan is None


async def test_skills_index_injected_into_system_prompt():
    llm = FakeLLM([_text(json.dumps(VALID_TRIAGE))])
    reg = ToolRegistry()
    session = AgentSession(scan_id="s1", llm=llm, registry=reg,
                           skills_index="- fp-patterns: 误报模式库", trace_sink=_Sink())
    role = load_roles()["triage"]
    await session.run(role, _triage_task(), TriageOutput)
    system = llm.calls[0][0][0]
    assert system.role == "system" and "fp-patterns" in system.content


def _triage_task():
    from vulnhound.contracts.agent_io import TriageTask
    from vulnhound.contracts.engine import BaselineResponse
    from vulnhound.contracts.results import Finding

    return TriageTask(
        scan_id="s1",
        finding=Finding(id="f1", scan_id="s1", check_id="sqli-error", entry_id="s1:e1",
                        severity="high", status="verified"),
        baseline=BaselineResponse(status=200, elapsed_ms=9.0, body_digest="ab",
                                  body_snippet="<html/>"),
        trace_digest="3 请求 200/500/200",
    )


def _report_task():
    from vulnhound.contracts.agent_io import ReportTask
    return ReportTask(scan_id="s1", findings=[], target_meta={})


def _attack_task():
    from vulnhound.contracts.agent_io import AttackTask
    from vulnhound.contracts.engine import BaselineResponse

    from vulnhound.contracts.results import Finding

    return AttackTask(
        scan_id="s1",
        finding=Finding(id="f1", scan_id="s1", check_id="sqli-error",
                        entry_id="s1:e1", severity="high", status="verified"),
        check_id="sqli-error",
        baseline=BaselineResponse(status=200, elapsed_ms=9.0, body_digest="ab",
                                  body_snippet=""),
        matched_signal="SQL syntax error", trace_digest="3 请求 200/500/200",
        entry_url="http://t/?id=1", entry_method="GET",
    )


def _recon_task():
    from vulnhound.contracts.agent_io import ReconTask
    return ReconTask(scan_id="s1", sitemap_digest="2 入口")


# —— 评审修复：强制挂载 / 白名单外工具的 trace ——


async def test_forced_skills_full_text_injected_into_system_prompt():
    from vulnhound.contracts.skills import SkillContent, SkillMeta

    async def loader(name):
        return SkillContent(meta=SkillMeta(name=name, description="d"),
                            body=f"# {name} 全文")

    llm = FakeLLM([_text(json.dumps(VALID_TRIAGE))])
    reg = ToolRegistry()
    session = AgentSession(scan_id="s1", llm=llm, registry=reg,
                           skills_index=None, trace_sink=_Sink(),
                           skill_loader=loader)
    role = load_roles()["triage"]  # 内置强制挂载 false-positive-patterns
    await session.run(role, _triage_task(), TriageOutput)
    system = llm.calls[0][0][0]
    assert "false-positive-patterns 全文" in system.content


async def test_forced_skill_missing_degrades_gracefully():
    async def loader(name):
        raise KeyError(name)

    llm = FakeLLM([_text(json.dumps(VALID_TRIAGE))])
    reg = ToolRegistry()
    session = AgentSession(scan_id="s1", llm=llm, registry=reg,
                           skills_index=None, trace_sink=_Sink(),
                           skill_loader=loader)
    role = load_roles()["triage"]
    result = await session.run(role, _triage_task(), TriageOutput)  # 缺技能不炸
    assert result.degraded is False
