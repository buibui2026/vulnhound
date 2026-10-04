"""内置工具（MVP）：http_request / run_check / get_sitemap / get_findings / submit_triage。

bash 工具 MVP 不提供（安全底线）。读侧与检测触发的真实实现分别由编排层
经注入点接线——tools 不 import engine/store（边界表：tools 只依赖 auth/mcp/contracts）。

已知契约缺口（M1 汇合时与 A/C 线 owner 对齐）：OutboundRequest 尚无
headers/body 字段，http_request 的 MVP schema 仅收 method/url。
"""

import json
from collections.abc import Awaitable, Callable

from vulnhound.contracts.authz import OutboundRequest
from vulnhound.contracts.engine import SiteMap
from vulnhound.contracts.protocols import GateKeeper
from vulnhound.contracts.results import Finding
from vulnhound.contracts.tools import Permission, ToolCtx, ToolError, ToolResult

SitemapProvider = Callable[[str], Awaitable[SiteMap | None]]
FindingsProvider = Callable[[str, list[str] | None], Awaitable[list[Finding]]]
TriageSubmitter = Callable[[str, str, str], Awaitable[None]]
ExploitSubmitter = Callable[[dict], Awaitable[None]]
CheckRunner = Callable[[str, str, ToolCtx], Awaitable[ToolResult]]

_METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE"]


def _execution_error(message: str) -> ToolResult:
    return ToolResult(ok=False, content=message,
                      error=ToolError(code="execution", message=message))


class HttpRequestTool:
    """经 GateKeeper 出站的 HTTP 请求（network 档）。"""

    name = "http_request"
    description = "发起一个 HTTP 请求（经授权门卫校验+限速+trace）。返回状态/耗时/摘要"
    permission = Permission.NETWORK

    def __init__(self, gate: GateKeeper):
        self._gate = gate
        self.parameters = {
            "type": "object",
            "properties": {
                "method": {"type": "string", "enum": _METHODS},
                "url": {"type": "string"},
            },
            "required": ["method", "url"],
        }

    async def run(self, args: dict, ctx: ToolCtx) -> ToolResult:
        req = OutboundRequest(
            url=args["url"],
            method=args["method"],
            initiator=f"tool:{self.name}",
            scan_id=ctx.scan_id,
        )
        baseline = await self._gate.send(req)
        return ToolResult(ok=True, content=json.dumps({
            "status": baseline.status,
            "elapsed_ms": baseline.elapsed_ms,
            "body_digest": baseline.body_digest,
            "body_snippet": baseline.body_snippet[:512],
            "headers": baseline.headers,
        }, ensure_ascii=False))


class RunCheckTool:
    """触发某个 vulndb 检测器（network 档；执行体由编排层注入）。"""

    name = "run_check"
    description = "对指定入口触发一个检测项（check_id），返回候选发现摘要"
    permission = Permission.NETWORK

    def __init__(self, runner: CheckRunner | None = None):
        self._runner = runner
        self.parameters = {
            "type": "object",
            "properties": {
                "check_id": {"type": "string"},
                "entry_id": {"type": "string"},
            },
            "required": ["check_id", "entry_id"],
        }

    async def run(self, args: dict, ctx: ToolCtx) -> ToolResult:
        if self._runner is None:
            return _execution_error("run_check 未接线（编排层未注册 runner）")
        return await self._runner(args["check_id"], args["entry_id"], ctx)


class GetSitemapTool:
    """读 SiteMap 摘要（safe 档，纯读）。"""

    name = "get_sitemap"
    description = "读取当前扫描的站点地图摘要（入口清单与统计）"
    permission = Permission.SAFE

    def __init__(self, provider: SitemapProvider | None = None):
        self._provider = provider
        self.parameters = {
            "type": "object",
            "properties": {"scan_id": {"type": "string"}},
            "required": ["scan_id"],
        }

    async def run(self, args: dict, ctx: ToolCtx) -> ToolResult:
        if self._provider is None:
            return _execution_error("get_sitemap 未接线（无 sitemap 提供者）")
        sitemap = await self._provider(args["scan_id"])
        if sitemap is None:
            return _execution_error("sitemap 不可用（引擎未产出）")
        lines = [
            f"target={sitemap.target_id} stats={json.dumps(sitemap.stats, ensure_ascii=False)}",
            *(f"{e.id} [{e.entry_type}] {e.method} {e.url}" for e in sitemap.entries),
        ]
        return ToolResult(ok=True, content="\n".join(lines))


class GetFindingsTool:
    """读候选/已验证 finding（safe 档，纯读）。"""

    name = "get_findings"
    description = "读取当前扫描的 finding 列表（可按状态过滤）"
    permission = Permission.SAFE

    def __init__(self, provider: FindingsProvider | None = None):
        self._provider = provider
        self.parameters = {
            "type": "object",
            "properties": {
                "scan_id": {"type": "string"},
                "status": {"type": "string",
                           "enum": ["candidate", "verified", "confirmed",
                                    "false_positive", "needs_review"]},
            },
            "required": ["scan_id"],
        }

    async def run(self, args: dict, ctx: ToolCtx) -> ToolResult:
        if self._provider is None:
            return _execution_error("get_findings 未接线（无 findings 提供者）")
        statuses = [args["status"]] if "status" in args else None
        findings = await self._provider(args["scan_id"], statuses)
        return ToolResult(ok=True, content=json.dumps(
            [f.model_dump(mode="json") for f in findings], ensure_ascii=False))


class SubmitTriageTool:
    """Triage 专属判定提交（safe 档；落库由编排层注入的 submitter 完成）。"""

    name = "submit_triage"
    description = "提交一个 finding 的研判结论（confirmed/false_positive/needs_review + 理由）"
    permission = Permission.SAFE

    def __init__(self, submitter: TriageSubmitter | None = None):
        self._submitter = submitter
        self.parameters = {
            "type": "object",
            "properties": {
                "finding_id": {"type": "string"},
                "verdict": {"type": "string",
                            "enum": ["confirmed", "false_positive", "needs_review"]},
                "reason": {"type": "string"},
            },
            "required": ["finding_id", "verdict", "reason"],
        }

    async def run(self, args: dict, ctx: ToolCtx) -> ToolResult:
        if self._submitter is None:
            return _execution_error("submit_triage 未接线（无提交器）")
        await self._submitter(args["finding_id"], args["verdict"], args["reason"])
        return ToolResult(ok=True,
                          content=f"已记录判定 {args['finding_id']}={args['verdict']}")


class SubmitExploitTool:
    """Attack 专属深挖结论提交（safe 档；落库由编排层注入的 submitter 完成）。"""

    name = "submit_exploit"
    description = ("提交一个 finding 的深挖结论（exploited + 严重级别 + 理由 + 证明请求/响应）。"
                   "每个 finding 必须且只能提交一次")
    permission = Permission.SAFE

    def __init__(self, submitter: ExploitSubmitter | None = None):
        self._submitter = submitter
        self.parameters = {
            "type": "object",
            "properties": {
                "finding_id": {"type": "string"},
                "exploited": {"type": "boolean"},
                "severity": {"type": "string",
                             "enum": ["critical", "high", "medium", "low"]},
                "rationale": {"type": "string"},
                "proof_request": {"type": "string",
                                  "description": "证明请求：方法 URL payload 摘要"},
                "proof_response": {"type": "string",
                                   "description": "证明响应：状态码 + 关键差异内容"},
            },
            "required": ["finding_id", "exploited", "severity", "rationale"],
        }

    async def run(self, args: dict, ctx: ToolCtx) -> ToolResult:
        if self._submitter is None:
            return _execution_error("submit_exploit 未接线（无提交器）")
        await self._submitter(args)
        return ToolResult(ok=True,
                          content=f"已记录深挖结论 {args['finding_id']}: "
                                  f"exploited={args['exploited']}")
