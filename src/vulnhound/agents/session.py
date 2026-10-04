"""AgentSession：轻量 agent loop（05-agents.md 核心循环）。

messages + tools(schema) → LLM → tool_calls（白名单校验→执行→结果回填→继续）
或 文本输出 → JSON 解析（schema 校验，失败带错误反馈重试 1 次）→ 返回。
熔断：max_turns（每轮 LLM 调用计 1）/ max_tokens（剩余预算作为 max_tokens 下传），
超限走降级（不抛异常）；LLM 不可用立即降级。
强制挂载：role.forced_skills 的全文经 skill_loader 预注入 system prompt。
可审计：每次 LLM 调用落一行 agent_traces（03 运行时契约）；M6 起可另接
event_sink 发射结构化执行流事件（agent_events 表，五类，spec §6）——
两路并行互不影响，event_sink 缺省 None 时行为与此前完全一致。
"""

import hashlib
import json
import uuid
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, ValidationError

from vulnhound.agents.degrade import degrade_output
from vulnhound.agents.roles import RoleDef
from vulnhound.contracts.errors import LLMUnavailable, PluginError
from vulnhound.contracts.llm import LLMMessage
from vulnhound.contracts.protocols import LLMClient
from vulnhound.contracts.rows import AgentEventType, AgentTraceRow
from vulnhound.contracts.skills import SkillContent
from vulnhound.contracts.tools import ToolCtx, ToolError, ToolResult
from vulnhound.tools.registry import ToolRegistry

TraceSink = Callable[[AgentTraceRow], Awaitable[None]]
SkillLoader = Callable[[str], Awaitable[SkillContent]]
AgentEventSink = Callable[[str, str, int, AgentEventType, dict], Awaitable[None]]
"""结构化执行流 sink：(scan_id, role, seq, event_type, payload)。

签名对齐 Store.append_agent_event，接线方可直传 store 方法；
seq 由本模块保证同一 scan+role 内递增。"""

_MAX_CONTEXT_MESSAGES = 24  # 超出即截断中段（保 system + 首任务 + 最近若干条）
_TAIL_KEEP = 12


class AgentResult(BaseModel):
    """统一返回：output 为 None 表示该角色降级为"不启用"（attack）。"""

    output: Any = None
    degraded: bool
    reason: str | None = None


class AgentSession:
    """按 scan 隔离的 agent 会话；一个实例服务一次 scan 的多角色任务。"""

    def __init__(self, *, scan_id: str, llm: LLMClient | None,
                 registry: ToolRegistry, skills_index: str | None = None,
                 trace_sink: TraceSink | None = None,
                 skill_loader: SkillLoader | None = None,
                 event_sink: AgentEventSink | None = None):
        self._scan_id = scan_id
        self._llm = llm
        self._registry = registry
        self._skills_index = skills_index
        self._trace_sink = trace_sink
        self._skill_loader = skill_loader
        self._event_sink = event_sink
        self._event_seq: dict[str, int] = {}  # role → 已发射事件数（seq 基数）

    async def run(self, role: RoleDef, task: BaseModel, output_model: type) -> AgentResult:
        ctx = ToolCtx(scan_id=self._scan_id, initiator=role.name)
        state = _RunState(role, task)
        await self._emit_event(role, "task_start",
                               {"task_json": task.model_dump(mode="json")})
        try:
            return await self._loop(role, output_model, ctx, state)
        finally:
            await self._emit_event(role, "done", {
                "total_turns": state.turns,
                "total_tokens": state.tokens_in + state.tokens_out,
                "total_tools": state.tools_used,
            })

    async def _loop(self, role: RoleDef, output_model: type,
                    ctx: ToolCtx, state: "_RunState") -> AgentResult:
        if self._llm is None:
            return AgentResult(output=degrade_output(role.name, state.task), degraded=True,
                               reason="未配置 LLM")
        messages = [LLMMessage(role="system", content=await self._system_prompt(role, output_model)),
                    LLMMessage(role="user", content=state.task.model_dump_json())]
        state.messages = messages

        while True:
            budget_reason = state.check_budget()
            if budget_reason:
                return AgentResult(output=degrade_output(role.name, state.task),
                                   degraded=True, reason=budget_reason)
            try:
                resp = await self._llm.complete(
                    state.shrunk_messages(),
                    tools=self._registry.schemas(role.tools),
                    max_tokens=state.remaining_tokens(),
                )
            except LLMUnavailable as e:
                return AgentResult(output=degrade_output(role.name, state.task),
                                   degraded=True, reason=str(e))
            state.turns += 1
            state.add_usage(resp.usage.prompt_tokens, resp.usage.completion_tokens)
            await self._emit_event(role, "llm_call", {
                "turn": state.turns,
                "tokens_in": state.last_tokens_in,
                "tokens_out": state.last_tokens_out,
                "decision": "tool_calls" if resp.finish_reason == "tool_calls" else "text",
                "message_digest": _messages_digest(state.messages),
            })

            if resp.finish_reason == "tool_calls" and resp.tool_calls:
                state.append(LLMMessage(role="assistant", content=resp.content,
                                        tool_calls=resp.tool_calls,
                                        reasoning=resp.reasoning))
                round_tools: list[str] = []
                for tc in resp.tool_calls:
                    result = await self._execute_tool(tc.name, tc.arguments, role, ctx)
                    round_tools.append(tc.name)
                    state.tools_used += 1
                    await self._emit_event(role, "tool_call", {
                        "tool_name": tc.name,
                        "permission": _permission_of(self._registry, tc.name),
                        "args_json": tc.arguments,
                        "result_json": result.content,
                        "trace_id": result.trace_id or "",
                    })
                    state.append(LLMMessage(role="tool", content=result.content,
                                            tool_call_id=tc.id))
                await self._write_trace(role, state, tools=round_tools)
                continue

            state.append(LLMMessage(role="assistant", content=resp.content,
                                    reasoning=resp.reasoning))
            parsed = _extract_json(resp.content or "")
            error = None
            out = None
            if parsed is None:
                if resp.finish_reason == "length":
                    # 输出被长度上限截断：重试要求精简，否则永远凑不出完整 JSON
                    error = "输出因长度限制被截断，请去掉全部解释文字，只输出精简的 JSON 对象"
                else:
                    error = "输出不是合法 JSON，请只输出符合 schema 的 JSON 对象"
            else:
                try:
                    out = output_model.model_validate(parsed)
                except ValidationError as e:
                    error = f"输出不符合 schema：{e}。请修正后重新输出 JSON"
            if out is not None:
                await self._emit_event(role, "output", {
                    "output_json": out.model_dump(mode="json"), "schema_valid": True})
                await self._write_trace(role, state, tools=[], output=resp.content)
                return AgentResult(output=out, degraded=False)
            if state.json_retried:
                await self._emit_event(role, "output", {
                    "output_json": parsed, "schema_valid": False})
                await self._write_trace(role, state, tools=[], output=resp.content)
                return AgentResult(output=degrade_output(role.name, state.task),
                                   degraded=True, reason=error or "输出校验失败")
            state.json_retried = True
            state.append(LLMMessage(role="user", content=error or ""))

    async def _emit_event(self, role: RoleDef, event_type: AgentEventType,
                          payload: dict) -> None:
        """结构化执行流事件（M6 §6）：与 _write_trace 并行；无 sink 零开销。"""
        if self._event_sink is None:
            return
        seq = self._event_seq.get(role.name, 0) + 1
        self._event_seq[role.name] = seq
        await self._event_sink(self._scan_id, role.name, seq, event_type, payload)

    async def _execute_tool(self, name: str, arguments: str,
                            role: RoleDef, ctx: ToolCtx) -> ToolResult:
        if name not in role.tools:
            message = f"工具 {name} 不在角色 {role.name} 白名单内"
            return ToolResult(ok=False, content=message,
                              error=ToolError(code="denied", message=message))
        try:
            args = json.loads(arguments) if arguments.strip() else {}
        except json.JSONDecodeError as e:
            message = f"工具参数不是合法 JSON: {e}"
            return ToolResult(ok=False, content=message,
                              error=ToolError(code="schema", message=message))
        if not isinstance(args, dict):
            message = "工具参数必须是 JSON 对象"
            return ToolResult(ok=False, content=message,
                              error=ToolError(code="schema", message=message))
        return await self._registry.run(name, args, ctx)

    async def _system_prompt(self, role: RoleDef, output_model: type | None = None) -> str:
        parts = [role.system_prompt]
        if output_model is not None:
            # 输出契约明示：不写清字段名，模型会自造（如 id 代替 finding_id）
            schema = json.dumps(output_model.model_json_schema(), ensure_ascii=False, indent=1)
            parts.append(
                f"\n\n## 最终输出契约（结束时只输出一个符合该 JSON Schema 的 JSON 对象，"
                f"不加任何解释或 markdown 围栏）\n{schema}")
        if self._skills_index:
            parts.append(f"\n\n## 可用技能（用 load_skill 工具按需读全文）\n{self._skills_index}")
        if role.forced_skills and self._skill_loader is not None:
            blocks = []
            for name in role.forced_skills:
                try:
                    content = await self._skill_loader(name)
                except (PluginError, KeyError):
                    continue  # 缺技能仅告警不阻塞（08-skills.md 错误处理）
                blocks.append(f"## 强制技能：{name}\n{content.body}")
            if blocks:
                parts.append("\n\n" + "\n\n".join(blocks))
        return "".join(parts)

    async def _write_trace(self, role: RoleDef, state: "_RunState", *,
                           tools: list[str], output: str | None = None) -> None:
        """每次 LLM 调用落一行 agent_traces（末轮携带输出摘要）。"""
        if self._trace_sink is None:
            return
        digest = hashlib.sha256(
            (output or "").encode()).hexdigest()[:16]
        await self._trace_sink(AgentTraceRow(
            id=uuid.uuid4().hex[:12],
            scan_id=self._scan_id,
            role=role.name,
            messages_digest=_messages_digest(state.messages),
            tool_calls=tools,
            tokens_in=state.last_tokens_in,
            tokens_out=state.last_tokens_out,
            output_digest=digest,
            ts=datetime.now(UTC),
        ))


class _RunState:
    """单次 run 的循环状态（预算/重试/消息序列）。"""

    def __init__(self, role: RoleDef, task: BaseModel):
        self.role = role
        self.task = task
        self.messages: list[LLMMessage] = []
        self.turns = 0
        self.tokens_in = 0
        self.tokens_out = 0
        self.last_tokens_in = 0
        self.last_tokens_out = 0
        self.tools_used = 0  # done 事件的 total_tools 累计（M6）
        self.json_retried = False

    def append(self, msg: LLMMessage) -> None:
        self.messages.append(msg)

    def add_usage(self, tin: int, tout: int) -> None:
        self.tokens_in += tin
        self.tokens_out += tout
        self.last_tokens_in = tin
        self.last_tokens_out = tout

    def check_budget(self) -> str | None:
        if self.turns >= self.role.max_turns:
            return f"max_turns 熔断（{self.turns}>={self.role.max_turns}）"
        if self.tokens_in + self.tokens_out >= self.role.max_tokens:
            return f"max_tokens 熔断（{self.tokens_in + self.tokens_out}）"
        return None

    def remaining_tokens(self) -> int:
        return max(1, self.role.max_tokens - self.tokens_in - self.tokens_out)

    def shrunk_messages(self) -> list[LLMMessage]:
        """上下文截断：保 system + 首任务 + 最近 _TAIL_KEEP 条，中段折叠为摘要。"""
        if len(self.messages) <= _MAX_CONTEXT_MESSAGES:
            return self.messages
        head = self.messages[:2]
        tail = self.messages[-_TAIL_KEEP:]
        middle = self.messages[2:-_TAIL_KEEP]
        tool_results = sum(1 for m in middle if m.role == "tool")
        folded = LLMMessage(
            role="user",
            content=f"[上下文已截断：省略 {len(middle)} 条中段消息，"
                    f"其中工具结果 {tool_results} 条（摘要：均已完成并回填）]",
        )
        return head + [folded] + tail


def _messages_digest(messages: list[LLMMessage]) -> str:
    """消息序列的短摘要（agent_traces 与 llm_call 事件共用同一算法）。"""
    return hashlib.sha256(json.dumps(
        [m.model_dump(exclude_none=True) for m in messages],
        ensure_ascii=False).encode()).hexdigest()[:16]


def _permission_of(registry: ToolRegistry, name: str) -> str:
    """工具权限档位（未注册的白名单外调用记 unknown）。"""
    tool = registry.get(name)
    return tool.permission.value if tool is not None else "unknown"


def _extract_json(text: str) -> Any:
    """从 LLM 文本提取 JSON：整体 → ```json 围栏 → 首尾大括号。"""
    stripped = text.strip()
    try:
        return json.loads(stripped)
    except json.JSONDecodeError:
        pass
    if "```" in stripped:
        fence = stripped.split("```")
        for chunk in fence[1::2]:  # 偶数位是代码块内容
            candidate = chunk.removeprefix("json").strip()
            try:
                return json.loads(candidate)
            except json.JSONDecodeError:
                continue
    start, end = stripped.find("{"), stripped.rfind("}")
    if start >= 0 and end > start:
        try:
            return json.loads(stripped[start:end + 1])
        except json.JSONDecodeError:
            return None
    return None
