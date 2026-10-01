"""RECON：连通性 probe + 登录钩子 + 插件辅助探测。engine 系领地。

登录钩子失败 = 回退匿名（establish 返回 None，不抛异常）；
hooks/aux_probe 均 try-except：增益能力失败不阻塞扫描（语义沿用 pipeline）。
"""
import logging

from vulnhound.contracts.authz import OutboundRequest
from vulnhound.contracts.state import ScanPhase
from vulnhound.engine.login import ConfigLoginExecutor
from vulnhound.orchestrator.phases.base import HandlerDeps
from vulnhound.orchestrator.scan_context import ScanContext
from vulnhound.orchestrator.scheduler import PhaseTask

logger = logging.getLogger(__name__)


async def login_hook(ctx: ScanContext, deps: HandlerDeps, task: PhaseTask) -> bool:
    """环境凭据登录（会话系注册）；失败回退匿名。返回是否建立会话。"""
    if deps.login is None:
        return False
    session = await ConfigLoginExecutor(ctx.keeper).establish(
        ctx.root, deps.login, scan_id=task.scan_id)
    if session is not None:
        ctx.sessions[task.scan_id] = session
        return True
    return False


class ReconHandler:
    phase = ScanPhase.RECON

    def __init__(self, deps: HandlerDeps, hooks: list | None = None):
        self._deps = deps
        # 已解析的钩子可调用（装配层经 discover_recon_hooks 解析 dotted 注入）
        self._hooks = hooks or []

    async def handle(self, ctx: ScanContext, task: PhaseTask) -> None:
        await ctx.keeper.send(OutboundRequest(
            url=ctx.root, method="GET", initiator="probe", scan_id=task.scan_id))
        for hook in self._hooks:
            try:
                await hook(ctx, self._deps, task)
            except Exception:
                logger.warning("recon 钩子失败（不阻塞）scan=%s", task.scan_id,
                               exc_info=True)
        if self._deps.aux_probe is not None:
            try:
                await self._deps.aux_probe(task.scan_id, ctx.root)
            except Exception:
                logger.warning("插件辅助探测失败（不阻塞）scan=%s",
                               task.scan_id, exc_info=True)
