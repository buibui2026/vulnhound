"""M2 全管线执行器：crawl→detect→verify→triage(LLM)→report(叙事)。

编排层是唯一允许 import engine/agents 的位置（边界表）；vulndb 注册表经
结构化协议注入（不产生 orchestrator→vulndb 依赖）；报告经钩子注入。
RECON 保持 M0 的 probe 行为（连通性确认，不变量 D 全程留痕）。

M2 范围（智能层接线，05-agents.md）：
- ANALYZE → ReconAgent：SiteMap 摘要进、ReconOutput 出；不可测入口在 DETECT
  跳过；LoginPlan 经登录执行器产出 SessionInfo，注入 DETECT/VERIFY 出站
- TRIAGE → TriageAgent：verified → confirmed/false_positive/needs_review，
  triage_reason 真实落库（降级文案仅在无 LLM/降级时出现）
- REPORT → ReportAgent：ReportOutput.sections → narratives 注入报告钩子
- 降级硬规则：llm=None 时三 phase 全部回到 M1 行为，扫描仍 completed

候选集为 scan 级内存缓存；断点恢复后 VERIFY 缓存失配则该轮跳过
（候选保持 candidate 状态可重试），重扫即重建。
"""

import logging
import os
from collections.abc import Awaitable, Callable, Mapping
from pathlib import Path
from typing import Literal, Protocol, cast
from urllib.parse import urlencode

from vulnhound.agents.pool import build_builtin_pool, default_skill_mounts
from vulnhound.agents.roles import RoleDef, load_roles
from vulnhound.agents.session import AgentSession
from vulnhound.contracts.agent_io import (
    LoginPlan,
    ReconOutput,
    ReconTask,
    ReportOutput,
    ReportTask,
    TriageOutput,
    TriageTask,
)
from vulnhound.contracts.authz import DenyReason, OutboundRequest
from vulnhound.contracts.engine import BaselineResponse, SessionInfo, SiteMap
from vulnhound.contracts.protocols import (
    Detector,
    EngineCtx,
    GateKeeper,
    GateSender,
    LLMClient,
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

logger = logging.getLogger(__name__)

ReportHook = Callable[[str, Mapping[str, str] | None], Awaitable[Path]]
AuxProbe = Callable[[str, str], Awaitable[None]]
"""插件辅助探测钩子（M4）：RECON 相位调用；出站经 GateKeeper（装配层保证），
实现方为 service 层（orchestrator 不感知 tools/mcp——边界表）。"""
FindingStatus = Literal["candidate", "verified", "confirmed",
                        "false_positive", "needs_review"]

_PARAM_APPLIES = {"query_param": "query", "form_field": "form"}
_DIGEST_MAX_ENTRIES = 80  # sitemap 摘要条目上限（防 prompt 爆炸）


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


def _sitemap_digest(sitemap: SiteMap) -> str:
    """SiteMap → Recon prompt 文本摘要：一行统计 + 每入口一行，超限截断。"""
    lines = [f"target={sitemap.target_id} stats={sitemap.stats or '{}'}"]
    for entry in sitemap.entries[:_DIGEST_MAX_ENTRIES]:
        params = ",".join(
            f"{p.name}@{p.location}={p.value or '?'}" for p in entry.params)
        lines.append(f"{entry.id} [{entry.entry_type}] {entry.method} {entry.url}"
                     + (f" params={params}" if params else ""))
    hidden = len(sitemap.entries) - _DIGEST_MAX_ENTRIES
    if hidden > 0:
        lines.append(f"…另有 {hidden} 条入口未列出（默认可测）")
    return "\n".join(lines)


def _cookies_from_headers(headers: Mapping[str, str]) -> dict[str, str]:
    """从 BaselineResponse.headers 解析 set-cookie（大小写不敏感）。"""
    cookies: dict[str, str] = {}
    for key, value in headers.items():
        if key.lower() != "set-cookie":
            continue
        pair = value.split(";", 1)[0].strip()
        name, sep, val = pair.partition("=")
        if sep and name.strip():
            cookies[name.strip()] = val.strip()
    return cookies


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
        llm: LLMClient | None = None,
        roles: dict[str, RoleDef] | None = None,
        login: LoginConfig | None = None,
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
        self._llm = llm
        self._roles = roles if roles is not None else load_roles()
        self._login = login
        if login is not None:
            # 登录态爬取必须避开会话杀伤链接（DVWA 的 logout.php 一击致命）
            exclude = self._crawl_config.exclude_paths
            if "logout" not in exclude:
                self._crawl_config = CrawlConfig(
                    max_depth=self._crawl_config.max_depth,
                    max_pages=self._crawl_config.max_pages,
                    exclude_paths=(*exclude, "logout"),
                )
        self._skills_index, self._skill_loader, self._skill_tool = (
            default_skill_mounts())
        self._recon: dict[str, ReconOutput] = {}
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
            if self._aux_probe is not None:
                try:  # 插件辅助动作失败不判扫描失败（可插拔）
                    await self._aux_probe(task.scan_id, root)
                except Exception:
                    logger.warning("插件辅助探测失败（不阻塞扫描）scan=%s",
                                   task.scan_id, exc_info=True)
        elif task.phase is ScanPhase.CRAWL:
            crawler = Crawler(self._send_for(task.scan_id), config=self._crawl_config)
            self._sitemaps[task.scan_id] = await crawler.crawl(
                root, scan_id=task.scan_id)
        elif task.phase is ScanPhase.ANALYZE:
            await self._analyze(task)
        elif task.phase is ScanPhase.DETECT:
            await self._detect(task)
        elif task.phase is ScanPhase.VERIFY:
            await self._verify(task)
        elif task.phase is ScanPhase.TRIAGE:
            await self._triage(task)
        elif task.phase is ScanPhase.REPORT:
            await self._report(task)

    # —— 智能层（M2）——

    def _agent_session(self, scan_id: str) -> AgentSession:
        """按 phase-run 组装 AgentSession：工具池提供者闭包到管线状态/store。"""

        async def _sitemap_provider(sid: str) -> SiteMap | None:
            return self._sitemaps.get(sid)

        async def _triage_submitter(finding_id: str, verdict: str,
                                     reason: str) -> None:
            await self._submit_triage(finding_id, verdict, reason)

        pool = build_builtin_pool(
            self._keeper,
            sitemap_provider=_sitemap_provider,
            findings_provider=self._store.get_findings,
            triage_submitter=_triage_submitter,
            load_skill_tool=self._skill_tool,
        )
        return AgentSession(
            scan_id=scan_id, llm=self._llm, registry=pool,
            skills_index=self._skills_index,
            trace_sink=self._store.append_agent_trace,
            skill_loader=self._skill_loader,
        )

    def _send_for(self, scan_id: str) -> GateSender:
        """登录会话注入后的出站函数（无会话即原样门卫）。"""
        info = self._sessions.get(scan_id)
        if info is None:
            return self._keeper.send

        async def _send(req: OutboundRequest) -> BaselineResponse:
            return await self._keeper.send(req, session=info)

        return _send

    def _ctx_for(self, scan_id: str, check: CheckDef) -> EngineCtx:
        return EngineCtx(
            scan_id=scan_id, check=check,
            send=self._send_for(scan_id),
            session=self._sessions.get(scan_id),
        )

    async def _submit_triage(self, finding_id: str, verdict: str,
                             reason: str) -> None:
        """triage 落库唯一入口（agent 工具与编排循环共用）。"""
        chain = await self._store.get_finding_chain(finding_id)
        await self._store.upsert_finding(chain.finding.model_copy(update={
            "status": cast(FindingStatus, verdict), "triage_reason": reason}))

    async def _analyze(self, task: PhaseTask) -> None:
        sitemap = await self._sitemap_for(task)
        if sitemap is None or self._llm is None:
            return  # 降级：入口默认全可测（Recon 降级规则的编排侧表达）
        result = await self._agent_session(task.scan_id).run(
            self._roles["recon"],
            ReconTask(scan_id=task.scan_id,
                      sitemap_digest=_sitemap_digest(sitemap),
                      target_hint=task.target),
            ReconOutput)
        out = result.output
        if not isinstance(out, ReconOutput):
            return
        self._recon[task.scan_id] = out
        if (out.login_plan is not None
                and task.scan_id not in self._sessions):
            info = await self._execute_login(out.login_plan, task)
            if info is not None:
                self._sessions[task.scan_id] = info

    async def _execute_login(self, plan: LoginPlan,
                             task: PhaseTask) -> SessionInfo | None:
        """LoginPlan → 出站登录 → SessionInfo；凭据只经 env，缺席即匿名。"""
        user = os.environ.get("VH_LAB_USER", "").strip()
        password = os.environ.get("VH_LAB_PASS", "").strip()
        if not (user and password):
            return None
        resp = await self._keeper.send(OutboundRequest(
            url=plan.login_url, method="POST", initiator="login",
            scan_id=task.scan_id,
            body=urlencode({"username": user, "password": password}),
            content_type="application/x-www-form-urlencoded"))
        if plan.verify_selector and plan.verify_selector not in resp.body_snippet:
            return None  # 登录未生效（页面特征缺失）→ 保持匿名
        cookies = _cookies_from_headers(resp.headers)
        if not cookies:
            # 门卫响应头子集暂不含 set-cookie、body 字段尚未消费（M3 ①②落地后真实生效）
            return None
        return SessionInfo(cookies=cookies, headers={},
                           established_by="recon_agent")

    # —— 内部 ——

    async def _sitemap_for(self, task: PhaseTask) -> SiteMap | None:
        sitemap = self._sitemaps.get(task.scan_id)
        if sitemap is None:
            crawler = Crawler(self._send_for(task.scan_id), config=self._crawl_config)
            sitemap = await crawler.crawl(
                task.target if task.target.endswith("/") else task.target + "/",
                scan_id=task.scan_id,
            )
            self._sitemaps[task.scan_id] = sitemap
        return sitemap

    def _untestable(self, scan_id: str) -> set[str]:
        out = self._recon.get(scan_id)
        if out is None:
            return set()
        return {d.entry_id for d in out.decisions if not d.testable}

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
            # send() 内部会按桶等待。误当未授权会静默丢弃检测项（M3 踩坑点）。
            if decision.allowed or decision.deny_reason is DenyReason.RATE_LIMITED:
                allowed.append(check)
        return allowed

    async def _detect(self, task: PhaseTask) -> None:
        sitemap = await self._sitemap_for(task)
        if sitemap is None:
            return
        send = self._send_for(task.scan_id)
        skip = self._untestable(task.scan_id)
        candidates: list = []
        for check in await self._authorized_checks(task):
            detector = self._registry.make_detector(check.id)
            ctx = self._ctx_for(task.scan_id, check)
            for entry in sitemap.entries:
                if entry.id in skip or entry.entry_type == "login":
                    # login=会话自举口，不当攻击面（注入会扰乱会话，M3）
                    continue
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
        send = self._send_for(task.scan_id)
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
        verified = await self._store.get_findings(task.scan_id, statuses=["verified"])
        if self._llm is None:
            # M1 降级研判：无 LLM → verified 全部 needs_review（文案保持不变）
            for f in verified:
                await self._store.upsert_finding(f.model_copy(update={
                    "status": "needs_review",
                    "triage_reason": "LLM 未配置：M1 降级研判",
                }))
            return
        sitemap = self._sitemaps.get(task.scan_id)
        entries = {e.id: e for e in sitemap.entries} if sitemap else {}
        send = self._send_for(task.scan_id)
        session = self._agent_session(task.scan_id)
        for f in verified:
            baseline = (await fetch_baseline(entries[f.entry_id], send,
                                             scan_id=task.scan_id)
                        if f.entry_id in entries else BaselineResponse(
                            status=0, elapsed_ms=0.0, body_digest="",
                            body_snippet=""))
            timeline = await self._store.get_trace_timeline(
                task.scan_id, finding_id=f.id)
            digest = "; ".join(
                f"{t.method} {t.status} {t.latency_ms or 0:.0f}ms"
                for t in timeline.http_traces) or "无 trace"
            result = await session.run(self._roles["triage"], TriageTask(
                scan_id=task.scan_id, finding=f, baseline=baseline,
                trace_digest=digest), TriageOutput)
            out = result.output
            if isinstance(out, TriageOutput) and not result.degraded:
                await self._submit_triage(f.id, out.verdict, out.reason)
            else:
                await self._store.upsert_finding(f.model_copy(update={
                    "status": "needs_review",
                    "triage_reason": f"LLM 降级：{result.reason or '研判不可用'}",
                }))

    async def _report(self, task: PhaseTask) -> None:
        if self._report_hook is None:
            return
        narratives: Mapping[str, str] | None = None
        if self._llm is not None:
            findings = await self._store.get_findings(task.scan_id)
            interesting = [f for f in findings
                           if f.status in ("confirmed", "needs_review")]
            if interesting:
                scan = await self._store.get_scan(task.scan_id)
                result = await self._agent_session(task.scan_id).run(
                    self._roles["report"],
                    ReportTask(scan_id=task.scan_id, findings=interesting,
                               target_meta={
                                   "target": scan.target_id,
                                   "requested_checks": ",".join(
                                       scan.requested_checks or [])}),
                    ReportOutput)
                out = result.output
                if isinstance(out, ReportOutput) and not result.degraded:
                    found = {s.finding_id: s.text for s in out.sections
                             if s.scope == "finding" and s.finding_id}
                    if found:
                        narratives = found  # overview 段落暂不消费（M5 HTML 位）
        await self._report_hook(task.scan_id, narratives)
