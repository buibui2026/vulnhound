"""M0 兼容执行器：recon=可达性 probe（经 GateKeeper），其余 phase 空跑。

A 线 engine / B 线 agents 就位前的过渡实现，M1 汇合时替换；
probe 出站 initiator="probe"，全程留痕（不变量 D）。
"""

from vulnhound.contracts.authz import OutboundRequest
from vulnhound.contracts.protocols import GateKeeper
from vulnhound.contracts.state import ScanPhase
from vulnhound.orchestrator.scheduler import PhaseTask


def target_root(target: str) -> str:
    """目标 URL 规范化为根路径（授权清单匹配与 probe 的锚点）。"""
    return target if target.endswith("/") else target + "/"


class ProbeExecutor:
    """仅 recon phase 经门卫发一个 GET probe；异常上抛由调度器熔断。"""

    def __init__(self, keeper: GateKeeper):
        self._keeper = keeper

    async def execute(self, task: PhaseTask) -> None:
        if task.phase is not ScanPhase.RECON:
            return
        await self._keeper.send(OutboundRequest(
            url=target_root(task.target), method="GET",
            initiator="probe", scan_id=task.scan_id))
