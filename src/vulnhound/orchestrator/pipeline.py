"""M1 全管线执行器：crawl→detect→verify→triage(降级)→report。

编排层是唯一允许 import engine 的位置（边界表）；vulndb 注册表经
结构化协议注入（不产生 orchestrator→vulndb 依赖）；报告经钩子注入。
RECON 保持 M0 的 probe 行为（连通性确认，不变量 D 全程留痕）。

M1 范围裁定（记录于汇合报告）：
- ANALYZE 空跑——无 LLM 时入口默认全可测（Recon 降级规则的编排侧表达）
- TRIAGE 降级——verified→needs_review（M2 接 B 线 TriageAgent 后替换）
- 候选集为 scan 级内存缓存；断点恢复后 VERIFY 缓存失配则该轮跳过
  （候选保持 candidate 状态可重试），重扫即重建

M3 增量：
- RECON 附带凭据登录（LoginConfig 经 env 注入）→ SessionInfo 闭包进
  全程出站（爬取/基线/检测/验证共用同一会话；登录失败回退匿名）
- login 入口不参与检测——会话自举口不是攻击面（注入凭据会扰乱会话）
- evidence.http_trace_ids 直连候选 trace_ids（取证链闭环）
"""

from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Literal, Protocol, cast

from vulnhound.contracts.authz import DenyReason, OutboundRequest
from vulnhound.contracts.engine import BaselineResponse, SessionInfo, SiteMap
from vulnhound.contracts.protocols import (
    Detector,
    EngineCtx,
    GateKeeper,
    GateSender,
    Store,
    Verifier,
)
from vulnhound.contracts.results import Evidence, Finding
from vulnhound.contracts.state import ScanPhase
from vulnhound.contracts.vulndb import CheckDef
from vulnhound.engine.baseline import fetch_baseline
from vulnhound.engine.crawler import CrawlConfig, Crawler
from vulnhound.engine.login import ConfigLoginExecutor, LoginConfig
from vulnhound.orchestrator.scheduler import PhaseTask

ReportHook = Callable[[str], Awaitable[Path]]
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
        login: LoginConfig | None = None,
    ):
        self._keeper = keeper
        self._store = store
        self._registry = registry
        self._report_hook = report_hook
        self._crawl_config = crawl_config or CrawlConfig()
        self._login = login
        if login is not None and "logout" not in self._crawl_config.exclude_paths:
            # 登录态爬取必须避开会话杀伤链接（DVWA 的 logout.php 一击致命）
            self._crawl_config = CrawlConfig(
                max_depth=self._crawl_config.max_depth,
                max_pages=self._crawl_config.max_pages,
                exclude_paths=(*self._crawl_config.exclude_paths, "logout"),
            )
        self._sitemaps: dict[str, SiteMap] = {}
        self._candidates: dict[str, list] = {}
        self._sessions: dict[str, SessionInfo] = {}

    async def execute(self, task: PhaseTask) -> None:
        root = task.target if task.target.endswith("/") else task.target + "/"
        if task.phase is ScanPhase.RECON:
            await self._keeper.send(OutboundRequest(
                url=root, method="GET", initiator="probe", scan_id=task.scan_id))
            if self._login is not None:
                session = await ConfigLoginExecutor(self._keeper).establish(
                    root, self._login, scan_id=task.scan_id)
                if session is not None:
                    self._sessions[task.scan_id] = session
        elif task.phase is ScanPhase.CRAWL:
            crawler = Crawler(self._sender_for(task.scan_id), config=self._crawl_config)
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

    def _sender_for(self, scan_id: str) -> GateSender:
        """会话闭包出站：RECON 建立的 SessionInfo 注入本 scan 全程请求。"""
        session = self._sessions.get(scan_id)
        if session is None:
            return self._keeper.send

        async def _send(req: OutboundRequest) -> BaselineResponse:
            return await self._keeper.send(req, session=session)

        return _send

    def _ctx_for(self, scan_id: str, check: CheckDef) -> EngineCtx:
        session = self._sessions.get(scan_id)
        return EngineCtx(
            scan_id=scan_id, check=check,
            send=self._sender_for(scan_id), session=session,
        )

    async def _sitemap_for(self, task: PhaseTask) -> SiteMap | None:
        sitemap = self._sitemaps.get(task.scan_id)
        if sitemap is None:
            crawler = Crawler(self._sender_for(task.scan_id), config=self._crawl_config)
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
            # 限速是节奏不是授权：RATE_LIMITED 只说明此刻桶空——
            # send() 内部会按桶等待。此处若误当未授权会静默丢弃检测项
            # （登录态爬取页数多，DETECT 起步时桶常为空，M3 踩坑点）。
            if decision.allowed or decision.deny_reason is DenyReason.RATE_LIMITED:
                allowed.append(check)
        return allowed

    async def _detect(self, task: PhaseTask) -> None:
        sitemap = await self._sitemap_for(task)
        if sitemap is None:
            return
        send = self._sender_for(task.scan_id)
        candidates: list = []
        for check in await self._authorized_checks(task):
            detector = self._registry.make_detector(check.id)
            ctx = self._ctx_for(task.scan_id, check)
            for entry in sitemap.entries:
                if entry.entry_type == "login":
                    continue  # 会话自举口归登录执行器，不当攻击面（注入会扰乱会话）
                if not _applies(check.applies_to, entry):
                    continue
                baseline = await fetch_baseline(
                    entry, send, scan_id=task.scan_id)
                for cand in await detector.detect(entry, baseline, ctx):
                    await self._store.save_evidence(cand.evidence_id, Evidence(
                        id=cand.evidence_id,
                        request_snippet=f"{cand.trigger_request.method} "
                                        f"{cand.trigger_request.url}" if cand.trigger_request else "",
                        response_snippet="",
                        poc_steps=[cand.matched_signal],
                        http_trace_ids=cand.trace_ids,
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
            ctx = self._ctx_for(task.scan_id, check)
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
