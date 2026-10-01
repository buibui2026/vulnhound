"""命令注入检测器：echo canary 执行回显判定（区别于输入原样反射）。"""


from vulnhound.contracts.engine import BaselineResponse, CandidateFinding, Entry
from vulnhound.contracts.protocols import EngineCtx
from vulnhound.engine.detectors.base import BaseDetector
from vulnhound.engine.httpbuild import derived_canary, inject_for_entry, injectable_params


def echoes_output(body: str, payload: str, canary: str) -> bool:
    """真执行判定：canary 出现次数多于完整 payload 出现次数。

    纯反射页面（搜索框回显等）两者相等——只有命令被 shell 执行后，
    输出的 canary 才会多于被反射的 payload 本身。
    """
    return body.count(canary) > body.count(payload)


class CommandInjectionDetector(BaseDetector):
    """多语法模板（;echo / |echo / `echo` 等）注入：执行回显即候选（每参数首个命中即止）。"""

    async def detect(
        self, entry: Entry, baseline: BaselineResponse, ctx: EngineCtx
    ) -> list[CandidateFinding]:
        findings: list[CandidateFinding] = []
        for param in injectable_params(entry, self.check.applies_to):
            canary = derived_canary(f"{ctx.scan_id}:{self.check_id}:{entry.id}:{param.name}")
            for template in self.check.payloads:
                payload = template.format(canary=canary)
                req = inject_for_entry(ctx, entry, param, payload)
                resp = await self.fire(ctx, req)
                if resp is None:
                    continue
                if echoes_output(resp.body_snippet, payload, canary):
                    syntax = template.split()[0][:8]  # ";echo" / "|echo" / "`echo…"
                    findings.append(self.candidate(
                        ctx, entry, param=param.name, payload=payload, request=req,
                        signal=f"canary 执行回显（{syntax} 语法）", confidence="high", resp=resp,
                    ))
                    break
        return findings
