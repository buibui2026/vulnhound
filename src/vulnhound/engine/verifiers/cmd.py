"""命令注入验证器：换语法重放 echo canary（无害命令），执行回显计数判定。"""

from vulnhound.contracts.engine import CandidateFinding, Verdict
from vulnhound.contracts.protocols import EngineCtx
from vulnhound.engine.detectors.cmd import echoes_output
from vulnhound.engine.httpbuild import derived_canary
from vulnhound.engine.verifiers.base import BaseVerifier, variant_request


class CommandInjectionVerifier(BaseVerifier):
    """低影响：只用 echo（无文件/网络类副作用）；备选语法独立于检测阶段命中的语法。"""

    ALTERNATES = ("|echo {canary}", "`echo {canary}`", "&echo {canary}", ";echo {canary}")

    async def verify(self, candidate: CandidateFinding, ctx: EngineCtx) -> Verdict:
        req = candidate.trigger_request
        if req is None or not candidate.matched_param:
            return self.verdict(candidate, "inconclusive", note="候选缺少触发请求上下文")
        vcanary = derived_canary(f"{candidate.id}:verify")
        outbound_failed = True
        for alt in self.ALTERNATES:
            payload = alt.format(canary=vcanary)
            resp = await self.replay(
                ctx, variant_request(req, candidate.matched_param, payload)
            )
            if resp is None:
                continue
            outbound_failed = False
            if echoes_output(resp.body_snippet, payload, vcanary):
                syntax = alt.split()[0][:6]
                return self.verdict(
                    candidate, "confirmed", note=f"备用语法 {syntax} 执行回显 canary"
                )
        if outbound_failed:
            return self.verdict(candidate, "inconclusive", note="重放全部出站失败")
        return self.verdict(candidate, "refuted", note="备用语法均未产生执行回显")
