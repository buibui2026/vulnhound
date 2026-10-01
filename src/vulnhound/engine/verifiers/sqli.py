"""SQL 注入两验证器：报错型（报错二次确认 + 永真/永假差分）、时间盲注（重放多数决）。"""

import re

from vulnhound.contracts.engine import CandidateFinding, Verdict
from vulnhound.contracts.protocols import EngineCtx
from vulnhound.engine.detectors.sqli import match_sql_error
from vulnhound.engine.verifiers.base import BaseVerifier, injected_value, variant_request


def _differential_pair(current: str) -> tuple[str, str] | None:
    """从当前注入值构造 (永真, 永假) 差分 payload；无法构造返回 None。

    以数值前缀 + 引号风格重建（如 "1'" → "1' AND '1'='1" / "1' AND '1'='2"），
    不直接拼接原始 payload——避免 "','" 等残缺值导致两变体同时语法错误。
    """
    num = re.match(r"\s*(\d+)", current)
    base = num.group(1) if num else "1"
    if "'" in current:
        return f"{base}' AND '1'='1", f"{base}' AND '1'='2"
    if '"' in current:
        return f'{base}" AND "1"="1', f'{base}" AND "1"="2'
    return f"{base} AND 1=1", f"{base} AND 1=2"


class ErrorBasedVerifier(BaseVerifier):
    """① 报错二次确认（重放触发请求）；② tautology/contradiction 响应差分。"""

    async def verify(self, candidate: CandidateFinding, ctx: EngineCtx) -> Verdict:
        req = candidate.trigger_request
        if req is None or not candidate.matched_param:
            return self.verdict(candidate, "inconclusive", note="候选缺少触发请求上下文")
        again = await self.replay(ctx, req)
        if again is None:
            return self.verdict(candidate, "inconclusive", note="重放出站失败")
        hit = match_sql_error(again.body_snippet)
        if hit is None:
            return self.verdict(candidate, "refuted", note="重放未复现数据库报错")

        current = injected_value(req, candidate.matched_param)
        pair = _differential_pair(current) if current is not None else None
        if pair is None:
            return self.verdict(candidate, "confirmed", note=f"{hit[0]} 报错复现（无差分上下文）")
        t_true = variant_request(req, candidate.matched_param, pair[0])
        t_false = variant_request(req, candidate.matched_param, pair[1])
        r_true, r_false = await self.replay(ctx, t_true), await self.replay(ctx, t_false)
        if r_true is None or r_false is None:
            return self.verdict(candidate, "confirmed", note=f"{hit[0]} 报错复现（差分出站失败）")
        if r_true.body_digest != r_false.body_digest:
            return self.verdict(
                candidate, "confirmed",
                note=f"{hit[0]} 报错复现 + 永真/永假差分显著",
            )
        return self.verdict(
            candidate, "inconclusive",
            note=f"{hit[0]} 报错复现但差分不显著（可能统一错误页/WAF）",
        )


class TimeBasedVerifier(BaseVerifier):
    """重放 ≥2 次多数决（契约 §2）：3 样本 ≥2 次延时命中才 confirmed——抗网络抖动。

    低影响：沿用检测阶段的同一 payload（SLEEP 5s 封顶），不加大延时。
    """

    REPLAYS = 2
    DELAY_MS = 4000.0

    async def verify(self, candidate: CandidateFinding, ctx: EngineCtx) -> Verdict:
        req = candidate.trigger_request
        if req is None:
            return self.verdict(candidate, "inconclusive", note="候选缺少触发请求上下文")
        votes = 1  # 首测延时命中是候选成立的前提
        attempts = 0
        for _ in range(self.REPLAYS):
            resp = await self.replay(ctx, req)
            if resp is None:
                continue
            attempts += 1
            if resp.elapsed_ms >= self.DELAY_MS:
                votes += 1
        if attempts == 0:
            return self.verdict(candidate, "inconclusive", note="重放全部出站失败")
        total = attempts + 1
        if votes * 2 > total:
            return self.verdict(
                candidate, "confirmed",
                note=f"时间盲注重放 {votes - 1}/{attempts} 命中（多数决 {votes}/{total}）",
            )
        return self.verdict(candidate, "refuted", note="重放未复现延时（疑似网络抖动）")
