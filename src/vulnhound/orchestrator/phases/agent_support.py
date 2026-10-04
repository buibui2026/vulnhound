"""agents 系共享支持：AgentSession 组装 + triage 落库（agents 系独占）。

`_agent_session` 与 `_submit_triage` 在 ANALYZE/TRIAGE/REPORT 三 handler
共用，故收此共享文件（brief 授权的取舍）。两处旧管线构造期单例（技能挂载、
内置角色回落）等价转为进程内一次构建——行为不变，仅装配位置移动。"""
from typing import Any

from vulnhound.agents.pool import build_builtin_pool, default_skill_mounts
from vulnhound.agents.roles import RoleDef, load_roles
from vulnhound.agents.session import AgentSession
from vulnhound.contracts.engine import SiteMap
from vulnhound.orchestrator.phases.base import HandlerDeps
from vulnhound.orchestrator.scan_context import ScanContext

# 进程级缓存契约（有意为之，钉住）：一进程一 wiring——技能挂载与内置角色
# 均进程级懒加载一次，同进程多个 runtime/executor 共享同一份（等价旧管线
# 构造期单例语义）。覆盖路径：roles 经 deps 注入逐 wiring 生效，缺席回落
# 才触达 _DEFAULT_ROLES；故多 runtime 并存时注入 roles 即可隔离，勿改缓存粒度。
_MOUNTS: tuple[str, Any, Any] | None = None
_DEFAULT_ROLES: dict[str, RoleDef] | None = None


def _skill_mounts() -> tuple[str, Any, Any]:
    """(skills_index, skill_loader, skill_tool) 三件套：进程内一次构建
    （等价旧管线 executor 构造期单例，三 handler 共享）。"""
    global _MOUNTS
    if _MOUNTS is None:
        _MOUNTS = default_skill_mounts()
    return _MOUNTS


def resolved_roles(deps: HandlerDeps) -> dict[str, RoleDef]:
    """roles 注入优先；缺席回落内置角色（旧管线 __init__ 同语义，一次加载）。"""
    global _DEFAULT_ROLES
    if deps.roles is not None:
        return deps.roles
    if _DEFAULT_ROLES is None:
        _DEFAULT_ROLES = load_roles()
    return _DEFAULT_ROLES


class _SessionGate:
    """会话感知门卫：agent 工具的 http_request 复用扫描登录态（RECON 建立的
    SessionInfo）。无 gate.send 的 session 参数透传时行为与原 gate 完全一致。"""

    def __init__(self, gate, ctx: ScanContext, scan_id: str):
        self._gate = gate
        self._ctx = ctx
        self._scan_id = scan_id

    async def check(self, req, **kw):
        return await self._gate.check(req, **kw)

    async def send(self, req, **kw):
        info = self._ctx.sessions.get(self._scan_id)
        if info is not None:
            kw.setdefault("session", info)
        return await self._gate.send(req, **kw)

    def __getattr__(self, name):
        return getattr(self._gate, name)


def agent_session(ctx: ScanContext, deps: HandlerDeps,
                  scan_id: str) -> AgentSession:
    """按 phase-run 组装 AgentSession：工具池提供者闭包到 deps/store。

    协作者（keeper/store）取 deps——贴旧管线构造期语义；
    装配层保证 ctx 与 deps 同源。sitemap 缓存是 scan 级状态，仅存于 ctx。
    """

    async def _sitemap_provider(sid: str) -> SiteMap | None:
        return ctx.sitemaps.get(sid)

    async def _triage_submitter(finding_id: str, verdict: str,
                                reason: str) -> None:
        await submit_triage(ctx, finding_id, verdict, reason)

    async def _exploit_submitter(args: dict) -> None:
        await submit_exploit(ctx, args)

    skills_index, skill_loader, skill_tool = _skill_mounts()
    pool = build_builtin_pool(
        _SessionGate(deps.keeper, ctx, scan_id),
        sitemap_provider=_sitemap_provider,
        findings_provider=deps.store.get_findings,
        triage_submitter=_triage_submitter,
        exploit_submitter=_exploit_submitter,
        load_skill_tool=skill_tool,
    )
    return AgentSession(
        scan_id=scan_id, llm=deps.llm, registry=pool,
        skills_index=skills_index,
        trace_sink=deps.store.append_agent_trace,
        skill_loader=skill_loader,
        event_sink=deps.store.append_agent_event,  # 结构化执行流（M6 §6）
    )


async def submit_triage(ctx: ScanContext, finding_id: str, verdict: str,
                        reason: str) -> None:
    """triage 落库唯一入口（agent 工具与编排循环共用）。"""
    chain = await ctx.store.get_finding_chain(finding_id)
    await ctx.store.upsert_finding(chain.finding.model_copy(update={
        "status": verdict, "triage_reason": reason}))


async def submit_exploit(ctx: ScanContext, args: dict) -> None:
    """attack 深挖结论落库唯一入口：confirmed/false_positive + 证明证据行。"""
    from vulnhound.contracts.results import Evidence  # 局部导入避免循环依赖

    chain = await ctx.store.get_finding_chain(args["finding_id"])
    status = "confirmed" if args.get("exploited") else "false_positive"
    reason = args.get("rationale") or ""
    proof_req = args.get("proof_request") or ""
    proof_resp = args.get("proof_response") or ""
    await ctx.store.upsert_finding(chain.finding.model_copy(update={
        "status": status,
        "triage_reason": f"Attack 深挖：{reason}",
    }))
    if proof_req or proof_resp:
        await ctx.store.save_evidence(args["finding_id"], Evidence(
            id=f"{args['finding_id']}:exploit",
            request_snippet=proof_req,
            response_snippet=proof_resp,
            poc_steps=[f"exploited={args.get('exploited')} "
                       f"severity={args.get('severity', 'medium')}"],
            http_trace_ids=[],
        ))
