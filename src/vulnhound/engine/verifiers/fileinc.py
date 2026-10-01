"""文件包含验证器：换路径形态读取同一已知文件，内容特征二次命中。"""

from vulnhound.contracts.engine import CandidateFinding, Verdict
from vulnhound.contracts.protocols import EngineCtx
from vulnhound.engine.detectors.fileinc import fingerprints_for, match_fingerprint
from vulnhound.engine.verifiers.base import BaseVerifier, injected_value, variant_request


class FileInclusionVerifier(BaseVerifier):
    """低影响：只读已知系统文件（passwd/hosts），不写不删。"""

    VARIANTS = (
        "/etc/passwd",
        "../../../../etc/passwd",
        "....//....//....//....//etc/passwd",
        "/etc/hosts",
        "../../../../etc/hosts",
    )

    async def verify(self, candidate: CandidateFinding, ctx: EngineCtx) -> Verdict:
        req = candidate.trigger_request
        if req is None or not candidate.matched_param:
            return self.verdict(candidate, "inconclusive", note="候选缺少触发请求上下文")
        current = injected_value(req, candidate.matched_param)
        outbound_failed = True
        for variant in self.VARIANTS:
            if variant == current:  # 与检测阶段完全相同的形态不重放，换形态才算复核
                continue
            resp = await self.replay(
                ctx, variant_request(req, candidate.matched_param, variant)
            )
            if resp is None:
                continue
            outbound_failed = False
            hit = match_fingerprint(resp.body_snippet, fingerprints_for(variant))
            if hit is not None:
                return self.verdict(
                    candidate, "confirmed", note=f"路径变体 {variant} 读取成功（{hit} 特征）"
                )
        if outbound_failed:
            return self.verdict(candidate, "inconclusive", note="重放全部出站失败")
        return self.verdict(candidate, "refuted", note="路径变体均未读到已知文件内容")
