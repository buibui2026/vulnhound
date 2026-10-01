"""AgentSession：轻量 agent loop（05-agents.md 核心循环）。

messages + tools(schema) → LLM → tool_calls（白名单校验→执行→结果回填→继续）
或 文本输出 → JSON 解析（schema 校验，失败带错误反馈重试 1 次）→ 返回。
熔断：max_turns / max_tokens，超限走降级（不抛异常）；LLM 不可用立即降级。
出站受控：工具只经白名单内的 Tool，Tool 经 GateKeeper（tools 层保证）。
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
from vulnhound.contracts.errors import LLMUnavailable
from vulnhound.contracts.llm import LLMMessage
from vulnhound.contracts.protocols import LLMClient
from vulnhound.contracts.rows import AgentTraceRow
from vulnhound.contracts.tools import ToolCtx, ToolError, ToolResult
from vulnhound.tools.registry import ToolRegistry

TraceSink = Callable[[AgentTraceRow], Awaitable[None]]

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
                 trace_sink: TraceSink | None = None):
        self._scan_id = scan_id
        self._llm = llm
        self._registry = registry
        self._skills_index = skills_index
        self._trace_sink = trace_sink

    async def run(self, role: RoleDef, task: BaseModel, output_model: type) -> AgentResult:
        ctx = ToolCtx(scan_id=self._scan_id, initiator=role.name)
        state = _RunState(role, task)

        if self._llm is None:
            return await self._finish(role, state, degraded=True, reason="未配置 LLM")
        messages = [LLMMessage(role="system", content=self._system_prompt(role)),
                    LLMMessage(role="user", content=task.model_dump_json())]
        state.messages = messages

        while True:
            budget_reason = state.check_budget()
            if budget_reason:
                return await self._finish(role, state, degraded=True, reason=budget_reason)
            try:
                resp = await self._llm.complete(
                    state.shrunk_messages(),
                    tools=self._registry.schemas(role.tools),
                )
            except LLMUnavailable as e:
                return await self._finish(role, state, degraded=True, reason=str(e))
            state.add_usage(resp.usage.prompt_tokens, resp.usage.completion_tokens)

            if resp.finish_reason == "tool_calls" and resp.tool_calls:
                state.append(LLMMessage(role="assistant", content=resp.content,
                                        tool_calls=resp.tool_calls))
                for tc in resp.tool_calls:
                    result = await self._execute_tool(tc.name, tc.arguments, role, ctx)
                    state.record_tool(tc.name)
                    state.append(LLMMessage(role="tool", content=result.content,
                                            tool_call_id=tc.id))
                continue

            state.append(LLMMessage(role="assistant", content=resp.content))
            parsed = _extract_json(resp.content or "")
            error = None
            if parsed is None:
                error = "输出不是合法 JSON，请只输出符合 schema 的 JSON 对象"
            else:
                try:
                    out = output_model.model_validate(parsed)
                    return await self._finish(role, state, output=out)
                except ValidationError as e:
                    error = f"输出不符合 schema：{e}。请修正后重新输出 JSON"
            if state.json_retried:
                return await self._finish(role, state, degraded=True,
                                          reason=error or "输出校验失败")
            state.json_retried = True
            state.append(LLMMessage(role="user", content=error or ""))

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

    def _system_prompt(self, role: RoleDef) -> str:
        parts = [role.system_prompt]
        if self._skills_index:
            parts.append(f"\n\n## 可用技能（用 load_skill 工具按需读全文）\n{self._skills_index}")
        return "".join(parts)

    async def _finish(self, role: RoleDef, state: "_RunState", *,
                      output: Any = None, degraded: bool = False,
                      reason: str | None = None) -> AgentResult:
        final_output = degrade_output(role.name, state.task) if degraded else output
        await self._write_trace(role, state, final_output)
        return AgentResult(output=final_output, degraded=degraded, reason=reason)

    async def _write_trace(self, role: RoleDef, state: "_RunState", output: Any) -> None:
        if self._trace_sink is None:
            return
        digest_text = json.dumps(
            [m.model_dump(exclude_none=True) for m in state.messages], ensure_ascii=False)
        output_text = (
            output.model_dump_json() if isinstance(output, BaseModel) else repr(output)
        )
        await self._trace_sink(AgentTraceRow(
            id=uuid.uuid4().hex[:12],
            scan_id=self._scan_id,
            role=role.name,
            messages_digest=hashlib.sha256(digest_text.encode()).hexdigest()[:16],
            tool_calls=state.tool_names,
            tokens_in=state.tokens_in,
            tokens_out=state.tokens_out,
            output_digest=hashlib.sha256(output_text.encode()).hexdigest()[:16],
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
        self.json_retried = False
        self.tool_names: list[str] = []

    def append(self, msg: LLMMessage) -> None:
        self.messages.append(msg)

    def add_usage(self, tin: int, tout: int) -> None:
        self.tokens_in += tin
        self.tokens_out += tout

    def record_tool(self, name: str) -> None:
        self.tool_names.append(name)
        self.turns += 1

    def check_budget(self) -> str | None:
        if self.turns >= self.role.max_turns:
            return f"max_turns 熔断（{self.turns}>={self.role.max_turns}）"
        if self.tokens_in + self.tokens_out >= self.role.max_tokens:
            return f"max_tokens 熔断（{self.tokens_in + self.tokens_out}）"
        return None

    def shrunk_messages(self) -> list[LLMMessage]:
        """上下文截断：保 system + 首任务 + 最近 _TAIL_KEEP 条，中段折叠。"""
        if len(self.messages) <= _MAX_CONTEXT_MESSAGES:
            return self.messages
        head = self.messages[:2]
        tail = self.messages[-_TAIL_KEEP:]
        folded = LLMMessage(role="user", content="[上下文已截断：中段消息省略]")
        return head + [folded] + tail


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
