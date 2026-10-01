"""反射型 XSS 验证器：带标签 canary 二次注入，判定是否未编码回显。"""

from vulnhound.contracts.engine import CandidateFinding, Verdict
from vulnhound.contracts.protocols import EngineCtx
from vulnhound.engine.httpbuild import derived_canary
from vulnhound.engine.verifiers.base import BaseVerifier, variant_request


class ReflectedXSSVerifier(BaseVerifier):
    """低影响：探测标签用无害 <b>（无脚本执行）；canary 为派生的字母数字串。"""

    async def verify(self, candidate: CandidateFinding, ctx: EngineCtx) -> Verdict:
        req = candidate.trigger_request
        if req is None or not candidate.matched_param:
            return self.verdict(candidate, "inconclusive", note="候选缺少触发请求上下文")
        vcanary = derived_canary(f"{candidate.id}:verify")
        probe = f"><b>{vcanary}</b>"
        resp = await self.replay(ctx, variant_request(req, candidate.matched_param, probe))
        if resp is None:
            return self.verdict(candidate, "inconclusive", note="重放出站失败")
        body = resp.body_snippet
        if f"<b>{vcanary}</b>" in body:
            return self.verdict(candidate, "confirmed", note="标签 canary 未编码回显")
        if vcanary in body:
            return self.verdict(
                candidate, "refuted", note="canary 回显但已被 HTML 实体编码"
            )
        return self.verdict(candidate, "inconclusive", note="验证 canary 未回显")
