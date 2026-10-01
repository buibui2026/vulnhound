"""ANALYZE：ReconAgent 研判入口可测性 + LoginPlan → 会话。agents 系领地。

`_analyze()/_execute_login()/_cookies_from_headers` 逐行搬移（仅机械替换）：
llm=None 即降级（入口默认全可测）；LoginPlan 仅在无会话时执行（M3 语义——
RECON 配置登录已建立的会话优先）；凭据只经 env，缺席即匿名。"""
import os
from collections.abc import Mapping
from urllib.parse import urlencode

from vulnhound.contracts.agent_io import LoginPlan, ReconOutput, ReconTask
from vulnhound.contracts.authz import OutboundRequest
from vulnhound.contracts.engine import SessionInfo
from vulnhound.contracts.state import ScanPhase
from vulnhound.orchestrator.phases.agent_support import agent_session, resolved_roles
from vulnhound.orchestrator.phases.base import HandlerDeps, sitemap_digest
from vulnhound.orchestrator.phases.crawl import CrawlHandler
from vulnhound.orchestrator.scan_context import ScanContext
from vulnhound.orchestrator.scheduler import PhaseTask


def cookies_from_headers(headers: Mapping[str, str]) -> dict[str, str]:
    """从 BaselineResponse.headers 解析 set-cookie（大小写不敏感）。"""
    cookies: dict[str, str] = {}
    for key, value in headers.items():
        if key.lower() != "set-cookie":
            continue
        pair = value.split(";", 1)[0].strip()
        name, sep, val = pair.partition("=")
        if sep and name.strip():
            cookies[name.strip()] = val.strip()
    return cookies


async def _execute_login(ctx: ScanContext, plan: LoginPlan,
                         task: PhaseTask) -> SessionInfo | None:
    """LoginPlan → 出站登录 → SessionInfo；凭据只经 env，缺席即匿名。"""
    user = os.environ.get("VH_LAB_USER", "").strip()
    password = os.environ.get("VH_LAB_PASS", "").strip()
    if not (user and password):
        return None
    resp = await ctx.keeper.send(OutboundRequest(
        url=plan.login_url, method="POST", initiator="login",
        scan_id=task.scan_id,
        body=urlencode({"username": user, "password": password}),
        content_type="application/x-www-form-urlencoded"))
    if plan.verify_selector and plan.verify_selector not in resp.body_snippet:
        return None  # 登录未生效（页面特征缺失）→ 保持匿名
    cookies = cookies_from_headers(resp.headers)
    if not cookies:
        # 门卫响应头子集暂不含 set-cookie、body 字段尚未消费（M3 ①②落地后真实生效）
        return None
    return SessionInfo(cookies=cookies, headers={},
                       established_by="recon_agent")


class AnalyzeHandler:
    phase = ScanPhase.ANALYZE

    def __init__(self, deps: HandlerDeps, *, crawl: CrawlHandler):
        self._deps = deps
        self._crawl = crawl

    async def handle(self, ctx: ScanContext, task: PhaseTask) -> None:
        sitemap = await self._crawl.sitemap_for(ctx, task)
        if sitemap is None or self._deps.llm is None:
            return  # 降级：入口默认全可测（Recon 降级规则的编排侧表达）
        result = await agent_session(ctx, self._deps, task.scan_id).run(
            resolved_roles(self._deps)["recon"],
            ReconTask(scan_id=task.scan_id,
                      sitemap_digest=sitemap_digest(sitemap),
                      target_hint=task.target),
            ReconOutput)
        out = result.output
        if not isinstance(out, ReconOutput):
            return
        ctx.recon_outputs[task.scan_id] = out
        if (out.login_plan is not None
                and task.scan_id not in ctx.sessions):
            info = await _execute_login(ctx, out.login_plan, task)
            if info is not None:
                ctx.sessions[task.scan_id] = info
