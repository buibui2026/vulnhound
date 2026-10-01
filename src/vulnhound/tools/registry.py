"""ToolRegistry：工具注册表 + 权限三档路由（06-tools.md）。

路由规则（写入契约测试）：
- 参数先过 JSON Schema 校验，失败立即返回 ToolError(code="schema")；
- safe 直行（无需 gate）；
- network 由工具实现经 GateKeeper 出站（注册表兜底捕获 AuthorizationDenied）；
- destructive 需授权清单中该 check_id 显式批准（工具须携带 check_id 属性、
  参数含 url），未批准拒绝；
- 工具异常不炸 session：一律转 ToolResult(code="execution")。
"""

from typing import Literal

from vulnhound.contracts.authz import OutboundRequest
from vulnhound.contracts.errors import AuthorizationDenied
from vulnhound.contracts.protocols import GateKeeper, Tool
from vulnhound.contracts.tools import Permission, ToolCtx, ToolError, ToolResult
from vulnhound.tools.schema import validate_schema

TRUNCATION_MARK = "\n…[已截断]"


def _truncate(result: ToolResult, limit: int) -> ToolResult:
    if len(result.content) <= limit:
        return result
    return result.model_copy(update={
        "content": result.content[:limit] + TRUNCATION_MARK,
        "truncated": True,
    })


class ToolRegistry:
    """agent 工具池：注册、白名单视图（LLM tools schema）、统一执行入口。"""

    def __init__(self, *, gate: GateKeeper | None = None, max_content: int = 8000):
        self._gate = gate
        self._max_content = max_content
        self._tools: dict[str, Tool] = {}

    def register(self, tool: Tool) -> None:
        self._tools[tool.name] = tool

    def unregister(self, name: str) -> None:
        """摘除工具（MCP server 卸载时由装配层调用）。未注册则无操作。"""
        self._tools.pop(name, None)

    def get(self, name: str) -> Tool | None:
        return self._tools.get(name)

    def names(self) -> list[str]:
        return sorted(self._tools)

    def schemas(self, whitelist: list[str] | None = None) -> list[dict]:
        """OpenAI tool calling 格式的工具清单（按角色白名单 + 管理页启停过滤）。"""
        from vulnhound.api.routes_tools import is_tool_enabled
        base = whitelist if whitelist is not None else self.names()
        names = [n for n in base if is_tool_enabled(n)]
        return [
            {
                "type": "function",
                "function": {
                    "name": t.name,
                    "description": t.description,
                    "parameters": t.parameters,
                },
            }
            for name in names
            if (t := self._tools.get(name)) is not None
        ]

    async def run(self, name: str, args: dict, ctx: ToolCtx) -> ToolResult:
        tool = self._tools.get(name)
        if tool is None:
            return self._err("execution", f"未注册工具: {name}")

        err = validate_schema(args, tool.parameters)
        if err is not None:
            return self._err("schema", err)

        if tool.permission is Permission.NETWORK and self._gate is None:
            return self._err("denied", "network 工具必须经 GateKeeper 出站（注册表未注入 gate）")

        if tool.permission is Permission.DESTRUCTIVE:
            decision_needed = await self._check_destructive(tool, args, ctx)
            if decision_needed is not None:
                return decision_needed

        try:
            return _truncate(await tool.run(args, ctx), self._max_content)
        except AuthorizationDenied as e:
            return self._err("denied", str(e))
        except Exception as e:  # noqa: BLE001 —— 契约要求：工具异常不炸 session，转为结果
            return self._err("execution", f"{type(e).__name__}: {e}")

    async def _check_destructive(
        self, tool: Tool, args: dict, ctx: ToolCtx
    ) -> ToolResult | None:
        """显式授权检查：拒绝时返回 denied 结果（放行返回 None 继续执行）。"""
        if self._gate is None:
            return self._err("denied", "destructive 工具需要 GateKeeper（未注入）")
        req = OutboundRequest(
            url=str(args.get("url", "")),
            method=str(args.get("method", "POST")),
            check_id=getattr(tool, "check_id", None),
            initiator=f"tool:{tool.name}",
            scan_id=ctx.scan_id,
        )
        decision = await self._gate.check(req)
        if not decision.allowed:
            reason = decision.deny_reason.value if decision.deny_reason else "unknown"
            return self._err("denied", f"destructive 未显式批准: {reason}")
        return None

    @staticmethod
    def _err(code: Literal["schema", "denied", "timeout", "execution"], message: str) -> ToolResult:
        return ToolResult(ok=False, content=message, error=ToolError(code=code, message=message))
