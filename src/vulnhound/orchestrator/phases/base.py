"""PhaseHandler 协议与共享助手。handler 只 import 本文件 + contracts/engine/agents/store。"""
from typing import Protocol, runtime_checkable

from vulnhound.contracts.authz import DenyReason, OutboundRequest
from vulnhound.contracts.engine import SiteMap
from vulnhound.contracts.protocols import GateKeeper, LLMClient, Store
from vulnhound.contracts.state import ScanPhase
from vulnhound.orchestrator.scan_context import ScanContext
from vulnhound.orchestrator.scheduler import PhaseTask

_PHASE_ARGS = {"query_param": "query", "form_field": "form"}


class HandlerDeps:
    """构造期依赖（装配层注入；handler 不得自行创建）。"""

    def __init__(self, *, store: Store, keeper: GateKeeper, registry,
                 llm: LLMClient | None = None, roles: dict | None = None,
                 report_hook=None, aux_probe=None, crawl_config=None,
                 login=None):
        self.store = store
        self.keeper = keeper
        self.registry = registry
        self.llm = llm
        self.roles = roles
        self.report_hook = report_hook
        self.aux_probe = aux_probe
        self.crawl_config = crawl_config
        self.login = login


@runtime_checkable
class PhaseHandler(Protocol):
    phase: ScanPhase

    async def handle(self, ctx: ScanContext, task: PhaseTask) -> None: ...


def applies(check_applies: list[str], entry) -> bool:
    kinds = {entry.entry_type}
    for p in entry.params:
        if p.location == "query":
            kinds.add("query_param")
        elif p.location == "form":
            kinds.add("form_field")
    return bool(set(check_applies) & kinds)


async def authorized_checks(ctx: ScanContext, task: PhaseTask) -> list:
    """检测项预筛：requested ∩ 授权白名单；限速是节奏不是授权（M3 踩坑修复保留）。"""
    row = await ctx.store.get_scan(task.scan_id)
    requested = set(row.requested_checks or [])
    root = task.target if task.target.endswith("/") else task.target + "/"
    allowed = []
    for check in ctx.registry.checks():
        if requested and check.id not in requested:
            continue
        decision = await ctx.keeper.check(OutboundRequest(
            url=root, method="GET", check_id=check.id,
            initiator="scheduler", scan_id=task.scan_id))
        if decision.allowed or decision.deny_reason is DenyReason.RATE_LIMITED:
            allowed.append(check)
    return allowed


def sitemap_digest(sitemap: SiteMap, limit: int = 80) -> str:
    """sitemap 摘要（防 prompt 爆炸）：一行统计 + 每入口一行，超限截断（沿用现管线格式）。"""
    lines = [f"target={sitemap.target_id} stats={sitemap.stats or '{}'}"]
    for entry in sitemap.entries[:limit]:
        params = ",".join(
            f"{p.name}@{p.location}={p.value or '?'}" for p in entry.params)
        lines.append(f"{entry.id} [{entry.entry_type}] {entry.method} {entry.url}"
                     + (f" params={params}" if params else ""))
    hidden = len(sitemap.entries) - limit
    if hidden > 0:
        lines.append(f"…另有 {hidden} 条入口未列出（默认可测）")
    return "\n".join(lines)
