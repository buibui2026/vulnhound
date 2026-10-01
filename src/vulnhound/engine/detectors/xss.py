"""反射型 XSS 检测器：确定性 canary 定位反射位置（body/属性/JS 上下文）。"""

import re

from vulnhound.contracts.engine import BaselineResponse, CandidateFinding, Entry
from vulnhound.contracts.protocols import EngineCtx
from vulnhound.engine.detectors.base import BaseDetector
from vulnhound.engine.httpbuild import derived_canary, inject_for_entry, injectable_params


def reflection_context(body: str, canary: str) -> str | None:
    """canary 原样出现时判定反射上下文；未出现返回 None。

    JS 优先于属性：`<script>var x='…'` 里 canary 前也是 `='`，
    但代码在 script 标签内才是 JS 上下文。
    """
    idx = body.find(canary)
    if idx < 0:
        return None
    before = body[:idx]
    if re.search(r"<script\b[^>]*>[^<]*$", before, re.IGNORECASE):
        return "JS 上下文"
    if re.search(r"=\s*[\"'][^\"']*$", before):
        return "属性值上下文"
    return "HTML body 上下文"


class ReflectedXSSDetector(BaseDetector):
    """payload 模板（{canary} 占位）逐个注入：canary 原样回显即候选（每参数首个命中即止）。

    canary 为确定性派生的纯字母数字串，探测阶段无副作用；
    编码与否的判定在验证器（带标签 canary 二次注入）。
    """

    async def detect(
        self, entry: Entry, baseline: BaselineResponse, ctx: EngineCtx
    ) -> list[CandidateFinding]:
        findings: list[CandidateFinding] = []
        for param in injectable_params(entry, self.check.applies_to):
            canary = derived_canary(f"{ctx.scan_id}:{self.check_id}:{entry.id}:{param.name}")
            for template in self.check.payloads:
                value = template.format(canary=canary)
                req = inject_for_entry(ctx, entry, param, value)
                resp = await self.fire(ctx, req)
                if resp is None:
                    continue
                context = reflection_context(resp.body_snippet, canary)
                if context is not None:
                    findings.append(self.candidate(
                        ctx, entry, param=param.name, payload=value, request=req,
                        signal=f"canary 原样回显于{context}", confidence="medium", resp=resp,
                    ))
                    break
        return findings
