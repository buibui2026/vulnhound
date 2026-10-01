"""检测器共享骨架：出站归因、OutboundError 吞噬、确定性候选 id。

Detector 是结构化协议（无需继承）——此基类只收敛公共实现；
「异常=检测器自身缺陷由编排层熔断」与「网络失败不产生 finding 不抛出」
两条语义在这里落地。
"""

from typing import Literal

from vulnhound.contracts.authz import OutboundRequest
from vulnhound.contracts.engine import BaselineResponse, CandidateFinding, Entry
from vulnhound.contracts.errors import OutboundError
from vulnhound.contracts.protocols import EngineCtx
from vulnhound.contracts.vulndb import CheckDef
from vulnhound.engine.httpbuild import digest8

Confidence = Literal["low", "medium", "high"]


class BaseDetector:
    def __init__(self, check: CheckDef) -> None:
        self.check = check
        self.check_id = check.id

    def candidate(
        self,
        ctx: EngineCtx,
        entry: Entry,
        *,
        param: str | None,
        payload: str,
        request: OutboundRequest,
        signal: str,
        confidence: Confidence,
        resp: BaselineResponse | None = None,
    ) -> CandidateFinding:
        """确定性候选：id/evidence_id 只由 (entry, check, param, payload) 决定。

        resp 提供触发请求的 http_trace 行 id（evidence 取证链直连，M3）。
        """
        cid = f"{entry.id}:{self.check_id}:{param or '-'}:{digest8(payload)}"
        return CandidateFinding(
            id=cid,
            check_id=self.check_id,
            entry_id=entry.id,
            evidence_id=f"{cid}:ev0",
            matched_signal=signal,
            confidence=confidence,
            trigger_request=request,
            matched_param=param,
            trace_ids=[resp.trace_id] if resp and resp.trace_id else [],
        )

    async def fire(self, ctx: EngineCtx, req: OutboundRequest) -> BaselineResponse | None:
        """出站并吞噬 OutboundError：该次探测视为无效，不产生 finding 也不抛出。"""
        try:
            return await ctx.send(req)
        except OutboundError:
            return None
