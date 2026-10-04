"""VERIFY：候选重放验证 → finding 状态机推进 + verdict 证据 ：v1。engine 系领地。

`_verify()` 逐行搬移（仅机械替换）：confirmed→verified / refuted→false_positive /
inconclusive→candidate；verdict.note 落 `{cand.id}:v1` 证据行（外键同指 finding，
detect/verify 两行证据在 get_finding_chain(finding.id) 同链取回）。
候选集读 ctx.candidates（scan 级缓存；断点恢复后失配即空轮跳过）。"""
from typing import Literal, cast

from vulnhound.contracts.results import Evidence, Finding
from vulnhound.contracts.state import ScanPhase
from vulnhound.orchestrator.phases.base import HandlerDeps
from vulnhound.orchestrator.phases.crawl import CrawlHandler
from vulnhound.orchestrator.scan_context import ScanContext
from vulnhound.orchestrator.scheduler import PhaseTask

FindingStatus = Literal["candidate", "verified", "confirmed",
                        "false_positive", "needs_review"]


class VerifyHandler:
    phase = ScanPhase.VERIFY

    def __init__(self, deps: HandlerDeps, *, crawl: CrawlHandler,
                 attack: "AttackCall | None" = None):
        self._deps = deps
        self._crawl = crawl
        self._attack = attack  # 兼容位：attack 已移至 TRIAGE 阶段（引擎/Agent 分段）

    async def handle(self, ctx: ScanContext, task: PhaseTask) -> None:
        candidates = ctx.candidates.get(task.scan_id, [])
        verified: list[Finding] = []
        for cand in candidates:
            check = ctx.registry.get(cand.check_id)
            verifier = ctx.registry.make_verifier(cand.check_id)
            engine_ctx = ctx.engine_ctx(check, task.scan_id)
            verdict = await verifier.verify(cand, engine_ctx)
            status = cast(FindingStatus, {"confirmed": "verified",
                                          "refuted": "false_positive"}.get(
                verdict.result, "candidate"))
            finding = Finding(
                id=cand.id, scan_id=task.scan_id, check_id=cand.check_id,
                entry_id=cand.entry_id, severity=check.severity, cwe=check.cwe,
                status=status,
            )
            await ctx.store.upsert_finding(finding)
            if status == "verified":
                verified.append(finding)
                _ = verified  # attack 已移至 TRIAGE；verified 仅作记录
            if verdict.note:
                # 外键同 detect：指向 finding；:v1 证据自身键为 {cand.id}:v1
                await ctx.store.save_evidence(
                    cand.id, Evidence(
                        id=f"{cand.id}:v1",
                        request_snippet="",
                        response_snippet=verdict.note,
                        poc_steps=[f"verdict={verdict.result}"],
                        http_trace_ids=[],
                    ))
        if self._attack is not None:  # 防御位：装配层不应再注入（attack 属 Agent 段）
            await self._attack(ctx, task, verified)
