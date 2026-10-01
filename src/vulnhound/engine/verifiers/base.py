"""验证器共享骨架：重放出站、OutboundError → inconclusive、触发请求变体构造。

低影响原则的公共落点：验证只重放/微变体触发请求，
不做新的探测面（无害 canary、最小延时约束在各验证器内注释）。
"""

from urllib.parse import parse_qsl, urlencode

from vulnhound.contracts.authz import OutboundRequest
from vulnhound.contracts.engine import BaselineResponse, CandidateFinding, Verdict
from vulnhound.contracts.errors import OutboundError
from vulnhound.contracts.protocols import EngineCtx
from vulnhound.contracts.vulndb import CheckDef
from vulnhound.engine.httpbuild import query_param_value, set_query_param


class BaseVerifier:
    def __init__(self, check: CheckDef) -> None:
        self.check = check
        self.check_id = check.id

    async def replay(self, ctx: EngineCtx, req: OutboundRequest) -> BaselineResponse | None:
        """重放出站；OutboundError 吞噬为 None（验证器永不抛异常）。"""
        try:
            return await ctx.send(req)
        except OutboundError:
            return None

    def verdict(
        self, candidate: CandidateFinding, result: str, *, note: str | None = None
    ) -> Verdict:
        return Verdict(
            candidate_id=candidate.id,
            result=result,  # type: ignore[arg-type]
            evidence_ids=[candidate.evidence_id],
            note=note,
        )


def variant_request(req: OutboundRequest, param: str, value: str) -> OutboundRequest:
    """触发请求的单参数值替换（query 进 URL / form body 进表单体），其余原样。"""
    if req.body is not None:
        pairs = [
            (k, value if k == param else v)
            for k, v in parse_qsl(req.body, keep_blank_values=True)
        ]
        if all(k != param for k, _ in pairs):
            pairs.append((param, value))
        return req.model_copy(update={"body": urlencode(pairs)})
    return req.model_copy(update={"url": set_query_param(req.url, param, value)})


def injected_value(req: OutboundRequest, param: str) -> str | None:
    """触发请求里 param 的当前注入值（query 或表单体）。"""
    if req.body is not None:
        for k, v in parse_qsl(req.body, keep_blank_values=True):
            if k == param:
                return v
        return None
    return query_param_value(req.url, param)
