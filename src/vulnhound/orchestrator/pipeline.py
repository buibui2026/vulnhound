"""管线分发器：深模块——小接口 execute(task)，特性逻辑全在 phases/。

装配：registry 目录发现 → importlib 解析 HandlerSpec.dotted → 注入共享 HandlerDeps；
构造签名与旧单类管线完全一致（调用方零改动）；ScanContext 按 scan_id 缓存复用，
phase 间共享状态（会话/sitemap/候选/recon）跨 execute() 存续，断点恢复语义等价。"""

import importlib
from collections.abc import Awaitable, Callable, Mapping
from pathlib import Path

from vulnhound.contracts.protocols import GateKeeper, LLMClient, Store
from vulnhound.contracts.state import ScanPhase
from vulnhound.engine.baseline import fetch_baseline
from vulnhound.engine.crawler import CrawlConfig
from vulnhound.engine.login import LoginConfig
from vulnhound.orchestrator.phases.attack import AttackAgentRunner
from vulnhound.orchestrator.phases.base import HandlerDeps, PhaseHandler
from vulnhound.orchestrator.phases.registry import discover_recon_hooks, discover_specs
from vulnhound.orchestrator.scan_context import ScanContext
from vulnhound.orchestrator.scheduler import PhaseTask

# 插件辅助探测钩子（M4）：RECON 相位调用；出站经 GateKeeper（装配层保证）
ReportHook = Callable[[str, Mapping[str, str] | None], Awaitable[Path]]
AuxProbe = Callable[[str, str], Awaitable[None]]
_CRAWL_REFS = frozenset({ScanPhase.ANALYZE, ScanPhase.DETECT, ScanPhase.VERIFY})


def _resolve(dotted: str):
    module_name, _, attr = dotted.rpartition(".")
    return getattr(importlib.import_module(module_name), attr)


class ScanPipelineExecutor:
    """异常上抛 = 调度器熔断（保留断点）。phase 实现见 phases/*_registration.py。"""

    def __init__(self, keeper: GateKeeper, store: Store, registry, *,
                 report_hook: ReportHook | None = None,
                 crawl_config: CrawlConfig | None = None,
                 llm: LLMClient | None = None, roles: dict | None = None,
                 login: LoginConfig | None = None, aux_probe: AuxProbe | None = None):
        self._deps = HandlerDeps(
            store=store, keeper=keeper, registry=registry, llm=llm, roles=roles,
            report_hook=report_hook, aux_probe=aux_probe,
            crawl_config=crawl_config or CrawlConfig(), login=login)
        self._handlers: dict[ScanPhase, PhaseHandler] = {}
        self._contexts: dict[str, ScanContext] = {}
        specs = discover_specs()  # 单次发现，两遍共用（免重复扫描注册目录）
        # 两遍式构造：先建"仅 deps"handler，再补 ANALYZE/DETECT/VERIFY 的 crawl 引用——免疫注册顺序
        for spec in specs:
            if spec.phase in _CRAWL_REFS:
                continue  # 第二遍注入 crawl
            cls = _resolve(spec.dotted)
            if spec.phase is ScanPhase.RECON:  # 钩子（dotted）由 session_registration 声明
                self._handlers[spec.phase] = cls(
                    self._deps, hooks=[_resolve(h) for h in discover_recon_hooks()])
            elif spec.phase is ScanPhase.TRIAGE:  # fetch/attack 显式注入（agents 系不默认依赖 engine）
                self._handlers[spec.phase] = cls(self._deps, fetch=fetch_baseline,
                                                attack=AttackAgentRunner(self._deps))
            else:  # CRAWL / REPORT
                self._handlers[spec.phase] = cls(self._deps)
        # 完整性预检前置（第一遍后、crawl 注入前）：CRAWL 缺失在此友好报错而非 KeyError
        missing = set(ScanPhase) - _CRAWL_REFS - set(self._handlers)
        if missing:
            raise RuntimeError(f"phase 未注册: {missing}")
        crawl = self._handlers[ScanPhase.CRAWL]
        for spec in specs:
            if spec.phase in _CRAWL_REFS:  # 共享 CRAWL 的 sitemap 按需重建
                self._handlers[spec.phase] = _resolve(spec.dotted)(
                    self._deps, crawl=crawl)
        missing = set(ScanPhase) - set(self._handlers)
        if missing:
            raise RuntimeError(f"phase 未注册: {missing}")

    def _ctx_for(self, task: PhaseTask) -> ScanContext:
        """scan 级 ScanContext 取/建：phase 间共享状态跨 execute() 存续。"""
        ctx = self._contexts.get(task.scan_id)
        if ctx is None:
            # 不变量：target 与 scheduler 同源（PhaseTask.target ← row.target_id，评审 T2+3 观察#6）
            ctx = ScanContext(scan_id=task.scan_id, target=task.target,
                              store=self._deps.store, keeper=self._deps.keeper,
                              registry=self._deps.registry)
            self._contexts[task.scan_id] = ctx
        return ctx

    def set_retest_filter(self, scan_id: str,
                          entry_ids: list[str] | None,
                          check_ids: list[str] | None) -> None:
        """定向复测范围（RETEST 提交前调用；detect 按此过滤入口/检测项）。"""
        ctx = self._ctx_for(PhaseTask(scan_id=scan_id, target="", phase=ScanPhase.RECON))
        ctx.retest_entries = set(entry_ids) if entry_ids else None
        ctx.retest_checks = set(check_ids) if check_ids else None

    async def execute(self, task: PhaseTask) -> None:
        await self._handlers[task.phase].handle(self._ctx_for(task), task)
