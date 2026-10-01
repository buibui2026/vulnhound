"""M1 全管线执行器：crawl→detect→verify→triage(降级)→report。

编排层是唯一允许 import engine 的位置（边界表）；vulndb 注册表经
结构化协议注入（不产生 orchestrator→vulndb 依赖）；报告经钩子注入。
RECON 保持 M0 的 probe 行为（连通性确认，不变量 D 全程留痕）。

M1 范围裁定（记录于汇合报告）：
- ANALYZE 空跑——无 LLM 时入口默认全可测（Recon 降级规则的编排侧表达）
- TRIAGE 降级——verified→needs_review（M2 接 B 线 TriageAgent 后替换）
- 候选集为 scan 级内存缓存；断点恢复后 VERIFY 缓存失配则该轮跳过
  （候选保持 candidate 状态可重试），重扫即重建
"""

import logging
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Literal, Protocol, cast

from vulnhound.contracts.authz import OutboundRequest
from vulnhound.contracts.engine import SiteMap
from vulnhound.contracts.protocols import Detector, EngineCtx, GateKeeper, Store, Verifier
from vulnhound.contracts.results import Evidence, Finding
from vulnhound.contracts.state import ScanPhase
from vulnhound.contracts.vulndb import CheckDef
from vulnhound.engine.baseline import fetch_baseline
from vulnhound.engine.crawler import CrawlConfig, Crawler
from vulnhound.orchestrator.scheduler import PhaseTask

logger = logging.getLogger(__name__)

ReportHook = Callable[[str], Awaitable[Path]]
AuxProbe = Callable[[str, str], Awaitable[None]]
"""插件辅助探测钩子（M4）：RECON 相位调用；出站经 GateKeeper（装配层保证），
实现方为 service 层（orchestrator 不感知 tools/mcp——边界表）。"""
FindingStatus = Literal["candidate", "verified", "confirmed",
                        "false_positive", "needs_review"]

_PARAM_APPLIES = {"query_param": "query", "form_field": "form"}


class RegistryLike(Protocol):
    """vulndb 注册表的结构化视图（避免 orchestrator→vulndb 静态依赖）。"""

    def checks(self) -> list[CheckDef]: ...
    def get(self, check_id: str) -> CheckDef: ...
    def make_detector(self, check_id: str) -> Detector: ...
    def make_verifier(self, check_id: str) -> Verifier: ...


def _applies(check_applies: list[str], entry) -> bool:
    kinds = {entry.entry_type}
    for p in entry.params:
        if p.location == "query":
            kinds.add("query_param")
        elif p.location == "form":
            kinds.add("form_field")
    return bool(set(check_applies) & kinds)


class ScanPipelineExecutor:
    """phase 驱动的完整扫描管线。异常上抛 = 调度器熔断（保留断点）。"""

    def __init__(
        self,
        keeper: GateKeeper,
        store: Store,
        registry: RegistryLike,
        *,
        report_hook: ReportHook | None = None,
        crawl_config: CrawlConfig | None = None,
        aux_probe: AuxProbe | None = None,
    ):
        self._keeper = keeper
        self._store = store
        self._registry = registry
        self._report_hook = report_hook
        self._crawl_config = crawl_config or CrawlConfig()
        self._aux_probe = aux_probe
        self._sitemaps: dict[str, SiteMap] = {}
        self._candidates: dict[str, list] = {}

    async def execute(self, task: PhaseTask) -> None:
        root = task.target if task.target.endswith("/") else task.target + "/"
        if task.phase is ScanPhase.RECON:
            await self._keeper.send(OutboundRequest(
                url=root, method="GET", initiator="probe", scan_id=task.scan_id))
            if self._aux_probe is not None:
                try:  # 插件辅助动作失败不判扫描失败（可插拔）
                    await self._aux_probe(task.scan_id, root)
                except Exception:
                    logger.warning("插件辅助探测失败（不阻塞扫描）scan=%s",
                                   task.scan_id, exc_info=True)
        elif task.phase is ScanPhase.CRAWL:
            crawler = Crawler(self._keeper.send, config=self._crawl_config)
            self._sitemaps[task.scan_id] = await crawler.crawl(
                root, scan_id=task.scan_id)
        elif task.phase is ScanPhase.ANALYZE:
            pass  # 无 LLM：入口默认全可测（Recon 降级规则）
        elif task.phase is ScanPhase.DETECT:
            await self._detect(task)
        elif task.phase is ScanPhase.VERIFY:
            await self._verify(task)
        elif task.phase is ScanPhase.TRIAGE:
            await self._triage(task)
        elif task.phase is ScanPhase.REPORT and self._report_hook is not None:
            await self._report_hook(task.scan_id)

    # —— 内部 ——

    async def _sitemap_for(self, task: PhaseTask) -> SiteMap | None:
        sitemap = self._sitemaps.get(task.scan_id)
        if sitemap is None:
            crawler = Crawler(self._keeper.send, config=self._crawl_config)
            sitemap = await crawler.crawl(
                task.target if task.target.endswith("/") else task.target + "/",
                scan_id=task.scan_id,
            )
            self._sitemaps[task.scan_id] = sitemap
        return sitemap

    async def _authorized_checks(self, task: PhaseTask) -> list:
        row = await self._store.get_scan(task.scan_id)
        requested = set(row.requested_checks or [])
        root = task.target if task.target.endswith("/") else task.target + "/"
        allowed = []
        for check in self._registry.checks():
            if requested and check.id not in requested:
                continue
            decision = await self._keeper.check(OutboundRequest(
                url=root, method="GET", check_id=check.id,
                initiator="scheduler", scan_id=task.scan_id))
            if decision.allowed:
                allowed.append(check)
        return allowed

    async def _detect(self, task: PhaseTask) -> None:
        sitemap = await self._sitemap_for(task)
        if sitemap is None:
            return
        candidates: list = []
        for check in await self._authorized_checks(task):
            detector = self._registry.make_detector(check.id)
            ctx = EngineCtx(scan_id=task.scan_id, check=check, send=self._keeper.send)
            for entry in sitemap.entries:
                if not _applies(check.applies_to, entry):
                    continue
                baseline = await fetch_baseline(
                    entry, self._keeper.send, scan_id=task.scan_id)
                for cand in await detector.detect(entry, baseline, ctx):
                    await self._store.save_evidence(cand.evidence_id, Evidence(
                        id=cand.evidence_id,
                        request_snippet=f"{cand.trigger_request.method} "
                                        f"{cand.trigger_request.url}" if cand.trigger_request else "",
                        response_snippet="",
                        poc_steps=[cand.matched_signal],
                        http_trace_ids=[],
                    ))
                    await self._store.upsert_finding(Finding(
                        id=cand.id, scan_id=task.scan_id, check_id=check.id,
                        entry_id=entry.id, severity=check.severity, cwe=check.cwe,
                        status="candidate",
                    ))
                    candidates.append(cand)
        self._candidates[task.scan_id] = candidates

    async def _verify(self, task: PhaseTask) -> None:
        candidates = self._candidates.get(task.scan_id, [])
        for cand in candidates:
            check = self._registry.get(cand.check_id)
            verifier = self._registry.make_verifier(cand.check_id)
            ctx = EngineCtx(scan_id=task.scan_id, check=check, send=self._keeper.send)
            verdict = await verifier.verify(cand, ctx)
            status = cast(FindingStatus, {"confirmed": "verified",
                                          "refuted": "false_positive"}.get(
                verdict.result, "candidate"))
            await self._store.upsert_finding(Finding(
                id=cand.id, scan_id=task.scan_id, check_id=cand.check_id,
                entry_id=cand.entry_id, severity=check.severity, cwe=check.cwe,
                status=status,
            ))
            if verdict.note:
                await self._store.save_evidence(
                    f"{cand.evidence_id}:v1", Evidence(
                        id=f"{cand.evidence_id}:v1",
                        request_snippet="",
                        response_snippet=verdict.note,
                        poc_steps=[f"verdict={verdict.result}"],
                        http_trace_ids=[],
                    ))

    async def _triage(self, task: PhaseTask) -> None:
        # M1 降级研判：无 LLM → verified 全部 needs_review（M2 接 TriageAgent）
        for f in await self._store.get_findings(task.scan_id, statuses=["verified"]):
            await self._store.upsert_finding(f.model_copy(update={
                "status": "needs_review",
                "triage_reason": "LLM 未配置：M1 降级研判",
            }))
