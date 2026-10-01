"""敏感文件验证器：幂等二次确认（重放同请求，200 + 指纹仍命中）。"""

from vulnhound.contracts.engine import CandidateFinding, Verdict
from vulnhound.contracts.protocols import EngineCtx
from vulnhound.engine.detectors.sensitive import fingerprint_of
from vulnhound.engine.verifiers.base import BaseVerifier


class SensitiveFilesVerifier(BaseVerifier):
    """低影响：纯 GET 只读重放（缓存/瞬时误报会被这一步排掉）。"""

    async def verify(self, candidate: CandidateFinding, ctx: EngineCtx) -> Verdict:
        req = candidate.trigger_request
        if req is None:
            return self.verdict(candidate, "inconclusive", note="候选缺少触发请求上下文")
        resp = await self.replay(ctx, req)
        if resp is None:
            return self.verdict(candidate, "inconclusive", note="重放出站失败")
        fp = fingerprint_of(req.url)
        if resp.status == 200 and fp is not None and fp[1].search(resp.body_snippet):
            return self.verdict(candidate, "confirmed", note=f"二次确认 200 + {fp[0]} 指纹")
        return self.verdict(
            candidate, "refuted", note="二次请求未复现（瞬时误报或资源已被移除）"
        )
