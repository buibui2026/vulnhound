"""ScanContext：一次扫描的共享状态与协作对象，按 scan_id 隔离。

phase 间通信只经此对象（handler 之间不共享可变属性）——
这是"汇合点内部子接缝"的状态侧。"""
from __future__ import annotations

from typing import TYPE_CHECKING

from vulnhound.contracts.authz import OutboundRequest
from vulnhound.contracts.engine import BaselineResponse, SessionInfo, SiteMap
from vulnhound.contracts.protocols import EngineCtx, GateKeeper, GateSender, Store
from vulnhound.contracts.vulndb import CheckDef

if TYPE_CHECKING:  # 仅类型期引用（phases.base 运行期 import 本模块，反向不得成环）
    from vulnhound.orchestrator.phases.base import RegistryLike


class ScanContext:
    def __init__(self, *, scan_id: str, target: str, store: Store,
                 keeper: GateKeeper, registry: RegistryLike):
        self.scan_id = scan_id
        self.target = target
        self.store = store
        self.keeper = keeper
        self.registry: RegistryLike = registry  # vulndb 结构化视图
        # —— 每 scan 缓存（断点恢复后失配则按需重建，语义沿用现管线）——
        self.sitemaps: dict[str, SiteMap] = {}
        self.candidates: dict[str, list] = {}
        self.sessions: dict[str, SessionInfo] = {}
        self.recon_outputs: dict[str, object] = {}
        # —— 定向复测过滤（None=全量；进程内有效，RETEST 前由装配层设置）——
        self.retest_entries: set[str] | None = None
        self.retest_checks: set[str] | None = None

    @property
    def root(self) -> str:
        return self.target if self.target.endswith("/") else self.target + "/"

    def send_for(self, scan_id: str | None = None) -> GateSender:
        """会话闭包出站：RECON/ANALYZE 建立的 SessionInfo 注入全程请求。"""
        info = self.sessions.get(scan_id or self.scan_id)
        if info is None:
            return self.keeper.send

        async def _send(req: OutboundRequest) -> BaselineResponse:
            return await self.keeper.send(req, session=info)

        return _send

    def engine_ctx(self, check: CheckDef, scan_id: str | None = None) -> EngineCtx:
        sid = scan_id or self.scan_id
        return EngineCtx(scan_id=sid, check=check,
                         send=self.send_for(sid), session=self.sessions.get(sid))
