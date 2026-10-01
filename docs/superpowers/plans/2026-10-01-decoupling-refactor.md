# 解耦重构实施计划（S1 汇合点 / S3 契约治理 / S4 护栏）

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 把汇合点重构成注册制深模块（phases/ 目录发现式注册 + ScanContext + runtime 拆 wiring），配契约治理与冲突护栏——验收 = 重演三特性并行 `merge-tree` 0 冲突、380+ 测试与真机集成保持绿。

**Architecture:** pipeline.py 从 424 行单类拆为：`ScanContext`（每扫描共享状态）+ `phases/`（每 phase 一个 Handler 文件，按归属分属 engine/agents/session 三个注册文件，目录发现制装配）+ pipeline 只做分发。runtime 的 llm/login/plugins 装配拆成三个独占 wiring 文件。契约加 CHANGELOG+指纹锁；本地加冲突干跑与标记检查护栏。

**Tech Stack:** 现栈不变（Python 3.12 / pydantic / pytest / import-linter）；新增仅脚本与测试。

**Spec:** [docs/architecture/decoupling-doctrine.md](../../../architecture/decoupling-doctrine.md) + [ADR-0001](../../../adr/0001-phase-registry-decoupling.md) + [boundaries.md 全局并行协议](../../../modules/boundaries.md)

## Global Constraints

- 行为等价：重构不改任何对外行为——`tests/orchestrator`、`tests/service`、`tests/api`、`tests/integration`（VH_LAB=1）全绿为准。
- import-linter 5 契约保持 KEPT；phases/ 内只 import contracts/engine/agents/store（orchestrator 层规则不变）。
- 每任务独立提交，四连绿才可提交（验证无管道直读末行——`pytest | tail` 会吞退出码）。
- 迁移纪律：代码从现 `pipeline.py`/`runtime.py` **搬移为主**，禁止顺手改语义；发现语义问题记入任务报告不改。
- 基线：`main@4447b9d`，工作分支 `feature/decoupling-refactor`（主工作树）。

## File Structure（目标形态）

```
src/vulnhound/orchestrator/
  scan_context.py            # ScanContext：每扫描共享状态 + send_for/ctx_for
  phases/
    __init__.py              # 对外门面：build_handlers()
    base.py                  # PhaseHandler 协议 + HandlerDeps + 共享助手
    recon.py  crawl.py  detect.py  verify.py      # engine 系（A 系领地）
    analyze.py  triage.py  report.py              # agents 系（M2 系领地）
    registry/                                   # 目录发现制（真·零冲突追加）
      __init__.py            # 扫描 *_registration.py 收集 HANDLERS/HOOKS
      engine_registration.py   # Crawl/Detect/Verify/ReconProbe
      agents_registration.py   # Analyze/Triage/Report
      session_registration.py  # recon-hooks: LoginHook（M3 系领地）
  pipeline.py                # 深模块：只剩分发（目标 <80 行）
src/vulnhound/service/
  llm_wiring.py  login_wiring.py  plugins_wiring.py   # 各自独占
  runtime.py                 # 只组合
contracts/CHANGELOG.md       # S3
tests/contracts/test_fingerprint.py                    # S3 指纹锁
scripts/merge-dryrun.sh  scripts/check-markers.sh  scripts/replay-parallel.sh  # S4
.vulnhound/pre-commit                                    # S4 钩子
```

**归属矩阵（重构后并行卡可直接引用）**：`phases/{crawl,detect,verify,recon}.py + registry/engine_registration.py` = 引擎系独占；`phases/{analyze,triage,report}.py + registry/agents_registration.py` = 智能系独占；`registry/session_registration.py + service/login_wiring.py` = 会话系独占；`service/plugins_wiring.py` = 插件系独占；`pipeline.py / scan_context.py / phases/base.py / runtime.py` = 禁改（变更走 owner）。

---

### Task 1: ScanContext + PhaseHandler 协议 + 共享助手

**Files:**
- Create: `src/vulnhound/orchestrator/scan_context.py`、`src/vulnhound/orchestrator/phases/__init__.py`、`src/vulnhound/orchestrator/phases/base.py`
- Test: `tests/orchestrator/test_context_base.py`

**Interfaces:**
- Produces: `ScanContext`（字段见代码）、`PhaseHandler` 协议、`HandlerDeps`、`authorized_checks(ctx) / applies() / sitemap_digest()` 助手。

- [ ] **Step 1: 失败测试**

```python
# tests/orchestrator/test_context_base.py
"""ScanContext 与 PhaseHandler 协议：共享状态按 scan 隔离 + 结构化匹配。"""
import pytest

from vulnhound.contracts.engine import Param
from vulnhound.orchestrator.phases.base import HandlerDeps, applies
from vulnhound.orchestrator.scan_context import ScanContext


def _ctx(scan_id="s1"):
    return ScanContext(scan_id=scan_id, target="http://t/")


def test_context_caches_are_per_scan_isolated():
    a, b = _ctx("s1"), _ctx("s2")
    a.sessions["s1"] = object()
    assert "s1" not in b.sessions and b.sessions == {}


def test_handler_protocol_structural():
    class _H:  # 纯结构实现即匹配
        phase_name = "detect"
        async def handle(self, ctx, task): ...
    from vulnhound.orchestrator.phases.base import PhaseHandler
    assert isinstance(_H(), PhaseHandler)


def test_applies_param_kinds():
    from vulnhound.contracts.engine import Entry
    e = Entry(id="e1", url="http://t/?id=1", method="GET", entry_type="url",
              params=[Param(name="id", location="query")])
    assert applies(["url"], e) and applies(["query_param"], e) and not applies(["form"], e)
```

- [ ] **Step 2: 跑红** `uv run pytest tests/orchestrator/test_context_base.py -q` → ModuleNotFoundError
- [ ] **Step 3: 实现**

```python
# src/vulnhound/orchestrator/scan_context.py
"""ScanContext：一次扫描的共享状态与协作对象，按 scan_id 隔离。

phase 间通信只经此对象（handler 之间不共享可变属性）——
这是"汇合点内部子接缝"的状态侧。"""
from vulnhound.contracts.authz import OutboundRequest
from vulnhound.contracts.engine import BaselineResponse, SessionInfo, SiteMap
from vulnhound.contracts.protocols import EngineCtx, GateKeeper, GateSender, Store
from vulnhound.contracts.vulndb import CheckDef


class ScanContext:
    def __init__(self, *, scan_id: str, target: str, store: Store,
                 keeper: GateKeeper, registry):
        self.scan_id = scan_id
        self.target = target
        self.store = store
        self.keeper = keeper
        self.registry = registry          # RegistryLike（vulndb）
        # —— 每 scan 缓存（断点恢复后失配则按需重建，语义沿用现管线）——
        self.sitemaps: dict[str, SiteMap] = {}
        self.candidates: dict[str, list] = {}
        self.sessions: dict[str, SessionInfo] = {}
        self.recon_outputs: dict[str, object] = {}

    @property
    def root(self) -> str:
        return self.target if self.target.endswith("/") else self.target + "/"

    def send_for(self, scan_id: str | None = None) -> GateSender:
        """会话闭包出站：RECON/ANALYZE 建立的 SessionInfo 注入全程请求。"""
        info = self.sessions.get(scan_id or self.scan_id)
        if info is None:
            return self.keeper.send

        async def _send(req: OutboundRequest) -> BaselineResponse:
            return await self.keeper.send(req, session=info)

        return _send

    def engine_ctx(self, check: CheckDef, scan_id: str | None = None) -> EngineCtx:
        sid = scan_id or self.scan_id
        return EngineCtx(scan_id=sid, check=check,
                         send=self.send_for(sid), session=self.sessions.get(sid))
```

```python
# src/vulnhound/orchestrator/phases/base.py
"""PhaseHandler 协议与共享助手。handler 只 import 本文件 + contracts/engine/agents/store。"""
from typing import Protocol

from vulnhound.contracts.authz import DenyReason, OutboundRequest
from vulnhound.contracts.engine import SiteMap
from vulnhound.contracts.protocols import GateKeeper, LLMClient, Store
from vulnhound.contracts.state import ScanPhase
from vulnhound.orchestrator.scan_context import ScanContext
from vulnhound.orchestrator.scheduler import PhaseTask

_PHASE_ARGS = {"query_param": "query", "form_field": "form"}


class HandlerDeps:
    """构造期依赖（装配层注入；handler 不得自行创建）。"""

    def __init__(self, *, store: Store, keeper: GateKeeper, registry,
                 llm: LLMClient | None = None, roles: dict | None = None,
                 report_hook=None, aux_probe=None, crawl_config=None,
                 login=None):
        self.store = store
        self.keeper = keeper
        self.registry = registry
        self.llm = llm
        self.roles = roles
        self.report_hook = report_hook
        self.aux_probe = aux_probe
        self.crawl_config = crawl_config
        self.login = login


class PhaseHandler(Protocol):
    phase: ScanPhase

    async def handle(self, ctx: ScanContext, task: PhaseTask) -> None: ...


def applies(check_applies: list[str], entry) -> bool:
    kinds = {entry.entry_type}
    for p in entry.params:
        if p.location == "query":
            kinds.add("query_param")
        elif p.location == "form":
            kinds.add("form_field")
    return bool(set(check_applies) & kinds)


async def authorized_checks(ctx: ScanContext, task: PhaseTask) -> list:
    """检测项预筛：requested ∩ 授权白名单；限速是节奏不是授权（M3 踩坑修复保留）。"""
    row = await ctx.store.get_scan(task.scan_id)
    requested = set(row.requested_checks or [])
    allowed = []
    for check in ctx.registry.checks():
        if requested and check.id not in requested:
            continue
        decision = await ctx.keeper.check(OutboundRequest(
            url=ctx.root, method="GET", check_id=check.id,
            initiator="scheduler", scan_id=task.scan_id))
        if decision.allowed or decision.deny_reason is DenyReason.RATE_LIMITED:
            allowed.append(check)
    return allowed


def sitemap_digest(sitemap: SiteMap, limit: int = 80) -> str:
    """sitemap 摘要（防 prompt 爆炸），沿用现管线格式。"""
    lines = [
        f"{e.entry_type} {e.method} {e.url} params={[p.name for p in e.params]}"
        for e in sitemap.entries[:limit]
    ]
    return "\n".join(lines) or "（无入口）"
```

`phases/__init__.py` 暂空（Task 6 补门面）。

- [ ] **Step 4: 跑绿 → Step 5: Commit** `feat(orchestrator): ScanContext 与 PhaseHandler 协议（汇合点子接缝）`

---

### Task 2: 目录发现制注册表

**Files:**
- Create: `src/vulnhound/orchestrator/phases/registry/__init__.py`、`registry/engine_registration.py`、`registry/agents_registration.py`、`registry/session_registration.py`
- Test: `tests/orchestrator/test_registry.py`

**Interfaces:**
- Consumes: Task 1 的 `PhaseHandler/HandlerDeps`；各 Handler 类（Task 3-5 提供——本任务先用占位 spec 验证发现机制，Task 6 替换真实导入）。
- Produces: `build_handlers(deps) -> dict[ScanPhase, PhaseHandler]`、`recon_hooks(deps) -> list`。

**关键设计（写进代码注释）**：注册表采用**目录发现制**——每个特性系独占一个 `*_registration.py`，声明 `HANDLERS = [...]`（dotted 路径列表）与可选 `RECON_HOOKS`。`registry/__init__.py` 用 `pkgutil` 扫描本目录收集。**新特性接入 = 新增注册文件，零共享编辑**（两个分支在同一文件末尾追加仍会冲突；目录级新增不会）。

- [ ] **Step 1: 失败测试**

```python
# tests/orchestrator/test_registry.py
"""目录发现制注册表：收集三系注册文件，重复 phase 拒绝。"""
import pytest

from vulnhound.contracts.state import ScanPhase


def test_engine_registration_declares_phases():
    from vulnhound.orchestrator.phases.registry import engine_registration as er
    assert {ScanPhase.CRAWL, ScanPhase.DETECT, ScanPhase.VERIFY} <= set(er.PHASES)


def test_agents_registration_declares_phases():
    from vulnhound.orchestrator.phases.registry import agents_registration as ar
    assert {ScanPhase.ANALYZE, ScanPhase.TRIAGE, ScanPhase.REPORT} <= set(ar.PHASES)


def test_discovery_collects_all_without_duplicates():
    from vulnhound.orchestrator.phases.registry import discover_specs
    specs = discover_specs()
    phases = [s.phase for s in specs]
    assert len(phases) == len(set(phases)), "phase 必须唯一"
    assert ScanPhase.RECON in phases
```

- [ ] **Step 2: 跑红 → Step 3: 实现**

```python
# src/vulnhound/orchestrator/phases/registry/__init__.py
"""目录发现制注册表（共享追加面的零冲突形态）。

特性系各独占一个 *_registration.py：
  engine_registration.py（爬取/检测/验证） agents_registration.py（智能三 phase）
  session_registration.py（recon 登录钩子）
新特性 = 新增注册文件 + 新增 handler 文件，不编辑任何既有文件。"""
import importlib
import pkgutil

from vulnhound.contracts.errors import PluginError
from vulnhound.contracts.state import ScanPhase


class HandlerSpec:
    def __init__(self, phase: ScanPhase, dotted: str):
        self.phase = phase
        self.dotted = dotted  # "vulnhound.orchestrator.phases.detect.DetectHandler"


def _load_registration_modules() -> list:
    mods = []
    for m in pkgutil.iter_modules(__path__):
        if m.name.endswith("_registration"):
            mods.append(importlib.import_module(f"{__name__}.{m.name}"))
    if not mods:
        raise PluginError("phases/registry/ 下无任何 *_registration.py")
    return mods


def discover_specs() -> list[HandlerSpec]:
    specs: list[HandlerSpec] = []
    seen: set[ScanPhase] = set()
    for mod in _load_registration_modules():
        for phase, dotted in getattr(mod, "HANDLERS", []):
            if phase in seen:
                raise PluginError(f"phase 重复注册: {phase}")
            seen.add(phase)
            specs.append(HandlerSpec(phase, dotted))
    return specs


def discover_recon_hooks() -> list[str]:
    out: list[str] = []
    for mod in _load_registration_modules():
        out.extend(getattr(mod, "RECON_HOOKS", []))
    return out
```

```python
# registry/engine_registration.py —— 引擎系（A 系领地）
"""爬取/检测/验证 + RECON 探针的注册。只许本系改此文件。"""
from vulnhound.contracts.state import ScanPhase

PHASES = {ScanPhase.RECON, ScanPhase.CRAWL, ScanPhase.DETECT, ScanPhase.VERIFY}
HANDLERS = [
    (ScanPhase.RECON, "vulnhound.orchestrator.phases.recon.ReconHandler"),
    (ScanPhase.CRAWL, "vulnhound.orchestrator.phases.crawl.CrawlHandler"),
    (ScanPhase.DETECT, "vulnhound.orchestrator.phases.detect.DetectHandler"),
    (ScanPhase.VERIFY, "vulnhound.orchestrator.phases.verify.VerifyHandler"),
]
```

```python
# registry/agents_registration.py —— 智能系（M2 系领地）
from vulnhound.contracts.state import ScanPhase

PHASES = {ScanPhase.ANALYZE, ScanPhase.TRIAGE, ScanPhase.REPORT}
HANDLERS = [
    (ScanPhase.ANALYZE, "vulnhound.orchestrator.phases.analyze.AnalyzeHandler"),
    (ScanPhase.TRIAGE, "vulnhound.orchestrator.phases.triage.TriageHandler"),
    (ScanPhase.REPORT, "vulnhound.orchestrator.phases.report.ReportHandler"),
]
```

```python
# registry/session_registration.py —— 会话系（M3 系领地）
RECON_HOOKS = [
    "vulnhound.orchestrator.phases.recon.login_hook",  # 函数名，recon 逐个调用
]
```

（Task 3-5 前，handler 模块尚不存在——本任务只测 PHASES 声明与 discover 的去重逻辑；
discover 的 dotted 解析在 Task 6 接通后由集成测试覆盖。）

- [ ] **Step 4: 跑绿 → Step 5: Commit** `feat(orchestrator): 目录发现制 phase 注册表`

---

### Task 3: engine 系 handler（recon/crawl）

**Files:**
- Create: `src/vulnhound/orchestrator/phases/recon.py`、`phases/crawl.py`
- Test: `tests/orchestrator/test_phase_recon_crawl.py`

**Interfaces:**
- Consumes: `ScanContext/HandlerDeps/authorized_checks`；`engine.login.ConfigLoginExecutor/LoginConfig`；`engine.crawler.Crawler/CrawlConfig`。
- Produces: `ReconHandler`（phase=RECON：probe → login_hook → aux_probe）、`login_hook`、`CrawlHandler`（phase=CRAWL）。
- 搬移源：现 `pipeline.py` `execute()` 的 RECON/CRAWL 分支（登录、logout 排除逻辑在 wiring，Task 7）。

- [ ] **Step 1: 失败测试**（MockTransport 门卫 + tmp store，沿用 tests/auth/test_guard.py 的 Env 模式）

```python
# tests/orchestrator/test_phase_recon_crawl.py 核心断言
async def test_recon_probe_login_aux_order(tmp_path):
    """probe → login_hook → aux_probe 顺序执行且互不吞噬。"""
    calls: list[str] = []
    # deps: 真 store + 真 guard(MockTransport 200) + login=LoginConfig(...) + aux_probe=记录
    # 断言 calls == ["probe", "login", "aux"]；登录失败(错误凭据页)时 calls == ["probe", "login-failed", "aux"]
    ...

async def test_crawl_populates_sitemap(tmp_path):
    """CrawlHandler 结果写入 ctx.sitemaps[scan_id]。"""
    ...
```

（实现者按 tests/auth/test_guard.py 的 `_env` 夹具模式补全上述两个用例的装配代码。）

- [ ] **Step 2: 跑红 → Step 3: 实现**

```python
# src/vulnhound/orchestrator/phases/recon.py
"""RECON：连通性 probe + 登录钩子 + 插件辅助探测。engine 系领地。"""
import logging
import os

from vulnhound.contracts.authz import OutboundRequest
from vulnhound.contracts.engine import SessionInfo
from vulnhound.contracts.state import ScanPhase
from vulnhound.engine.login import ConfigLoginExecutor
from vulnhound.orchestrator.phases.base import HandlerDeps, PhaseHandler
from vulnhound.orchestrator.scan_context import ScanContext
from vulnhound.orchestrator.scheduler import PhaseTask

logger = logging.getLogger(__name__)


async def login_hook(ctx: ScanContext, deps: HandlerDeps, task: PhaseTask) -> bool:
    """环境凭据登录（会话系注册）；失败回退匿名。返回是否建立会话。"""
    if deps.login is None:
        return False
    session = await ConfigLoginExecutor(ctx.keeper).establish(
        ctx.root, deps.login, scan_id=task.scan_id)
    if session is not None:
        ctx.sessions[task.scan_id] = session
        return True
    return False


class ReconHandler:
    phase = ScanPhase.RECON

    def __init__(self, deps: HandlerDeps, hooks: list | None = None):
        self._deps = deps
        self._hooks = hooks or []  # dotted 函数名，装配层解析注入

    async def handle(self, ctx: ScanContext, task: PhaseTask) -> None:
        await ctx.keeper.send(OutboundRequest(
            url=ctx.root, method="GET", initiator="probe", scan_id=task.scan_id))
        for hook in self._hooks:
            try:
                await hook(ctx, self._deps, task)
            except Exception:
                logger.warning("recon 钩子失败（不阻塞）scan=%s", task.scan_id,
                               exc_info=True)
        if self._deps.aux_probe is not None:
            try:
                await self._deps.aux_probe(task.scan_id, ctx.root)
            except Exception:
                logger.warning("插件辅助探测失败（不阻塞）scan=%s",
                               task.scan_id, exc_info=True)
```

```python
# src/vulnhound/orchestrator/phases/crawl.py
"""CRAWL：BFS 同源爬取 → sitemap 入 ctx。engine 系领地。"""
from vulnhound.contracts.state import ScanPhase
from vulnhound.engine.crawler import Crawler
from vulnhound.orchestrator.phases.base import HandlerDeps, PhaseHandler
from vulnhound.orchestrator.scan_context import ScanContext
from vulnhound.orchestrator.scheduler import PhaseTask


class CrawlHandler:
    phase = ScanPhase.CRAWL

    def __init__(self, deps: HandlerDeps):
        self._deps = deps

    async def handle(self, ctx: ScanContext, task: PhaseTask) -> None:
        crawler = Crawler(ctx.send_for(task.scan_id), config=self._deps.crawl_config)
        ctx.sitemaps[task.scan_id] = await crawler.crawl(
            ctx.root, scan_id=task.scan_id)

    async def sitemap_for(self, ctx: ScanContext, task: PhaseTask):
        """DETECT/VERIFY 缓存失配时按需重建（断点恢复语义沿用）。"""
        if task.scan_id not in ctx.sitemaps:
            await self.handle(ctx, task)
        return ctx.sitemaps.get(task.scan_id)
```

- [ ] **Step 4: 跑绿 → Step 5: Commit** `feat(orchestrator): recon/crawl handler（engine 系领地）`

---

### Task 4: engine 系 handler（detect/verify）

**Files:**
- Create: `src/vulnhound/orchestrator/phases/detect.py`、`phases/verify.py`
- Test: `tests/orchestrator/test_phase_detect_verify.py`

**Interfaces:**
- Consumes: Task 1/3 全部；`engine.baseline.fetch_baseline`。
- Produces: `DetectHandler`（phase=DETECT）、`VerifyHandler`（phase=VERIFY）。
- 搬移源：现 `pipeline.py` `_detect()`（316-349 行）与 `_verify()`（351-383 行）**逐行搬移**，仅做三处机械替换：`self._X` → `deps.X`/`ctx.X`；`self._ctx_for(...)` → `ctx.engine_ctx(...)`；`self._sitemap_for(task)` → `crawl.sitemap_for(ctx, task)`（经 deps 注入 crawl handler 引用）。

- [ ] **Step 1: 失败测试**（ScriptedSend 模式沿用 tests/engine 既有夹具；断言三件事：候选/evidence/finding 落库、login 入口被跳过、`evidence.http_trace_ids == cand.trace_ids`）

```python
# tests/orchestrator/test_phase_detect_verify.py 核心断言（装配按 tests/engine 夹具模式补全）
async def test_detect_skips_login_and_persists(...):
    ...
    assert all(f.entry_id != login_entry.id for f in findings)
    assert evidence_rows and evidence_rows[0].http_trace_ids  # trace 直连

async def test_verify_maps_verdict_status(...):
    # confirmed→verified / refuted→false_positive / inconclusive→candidate
    ...
```

- [ ] **Step 2: 跑红 → Step 3: 实现**（DetectHandler/VerifyHandler 骨架同 Task 3 模式：`__init__(self, deps, *, crawl)`；`handle()` 体 = 搬移后的 `_detect/_verify` 全文，含 login 排除、`_applies` 过滤、`authorized_checks`、trace_ids 直连、verdict 证据 `:v1`）
- [ ] **Step 4: 跑绿 → Step 5: Commit** `feat(orchestrator): detect/verify handler（engine 系领地）`

---

### Task 5: agents 系 handler（analyze/triage/report）

**Files:**
- Create: `src/vulnhound/orchestrator/phases/analyze.py`、`phases/triage.py`、`phases/report.py`
- Test: `tests/orchestrator/test_phase_agents.py`

**Interfaces:**
- Consumes: Task 1-4；`agents.pool/roles/session`、`contracts.agent_io.*`。
- Produces: `AnalyzeHandler/TriageHandler/ReportHandler`。
- 搬移源：现 `pipeline.py` `_analyze()(239-257)/_agent_session()(190-212)/_execute_login()(259-280)/_untestable()/_triage()(385-420)/_report()(422-460 行区间)` 与模块级 `_cookies_from_headers/_sitemap_digest`。`_agent_session` 与 `_submit_triage` 收进 analyze/triage 各自文件或共享 `phases/agent_support.py`（实现者按内聚取舍，两个 handler 都用时放 agent_support.py——**agents 系独占**）。

- [ ] **Step 1: 失败测试**（沿用 tests/orchestrator/test_pipeline 既有 FakeLLM 模式：llm=None 三 phase 全走降级且不炸；FakeLLM 时 TriageOutput 落 triage_reason、ReportOutput 变 narratives 传给 report_hook）
- [ ] **Step 2: 跑红 → Step 3: 实现**（逐段搬移，机械替换同 Task 4；`_execute_login` 保留"仅在无会话时执行"的 M3 语义）
- [ ] **Step 4: 跑绿 → Step 5: Commit** `feat(orchestrator): analyze/triage/report handler（agents 系领地）`

---

### Task 6: pipeline.py 重写为深模块（分发器）

**Files:**
- Modify: `src/vulnhound/orchestrator/pipeline.py`（整体替换，目标 <80 行）、`phases/__init__.py`
- Test: 既有 `tests/orchestrator/test_pipeline*.py`、`tests/orchestrator/test_runner.py` 全量（**不新增**——本任务是等价重构，回归即验收）

**Interfaces:**
- Consumes: Task 1-5 全部。
- Produces: `ScanPipelineExecutor(keeper, store, registry, *, report_hook, crawl_config, llm, roles, login, aux_probe)` —— **签名与现版完全一致**（调用方 service/runtime 零改动即可切换）。

- [ ] **Step 1: 实现**

```python
# src/vulnhound/orchestrator/pipeline.py（替换全文）
"""管线分发器：深模块——小接口 execute(task)，特性逻辑全在 phases/。

装配：registry 目录发现 → importlib 解析 HandlerSpec.dotted → 注入 HandlerDeps。
构造签名与旧版一致（调用方零改动）；RECON 钩子由 session_registration 声明。"""
import importlib
from pathlib import Path
from collections.abc import Awaitable, Callable

from vulnhound.contracts.protocols import GateKeeper, Store
from vulnhound.contracts.state import ScanPhase
from vulnhound.engine.crawler import CrawlConfig
from vulnhound.orchestrator.phases.base import HandlerDeps, PhaseHandler
from vulnhound.orchestrator.phases.registry import discover_recon_hooks, discover_specs
from vulnhound.orchestrator.scan_context import ScanContext
from vulnhound.orchestrator.scheduler import PhaseTask

ReportHook = Callable[..., Awaitable[Path]]


def _resolve(dotted: str):
    module_name, _, attr = dotted.rpartition(".")
    return getattr(importlib.import_module(module_name), attr)


class ScanPipelineExecutor:
    """异常上抛 = 调度器熔断（保留断点）。phase 实现见 phases/*_registration.py。"""

    def __init__(self, keeper: GateKeeper, store: Store, registry, *,
                 report_hook=None, crawl_config: CrawlConfig | None = None,
                 llm=None, roles: dict | None = None, login=None, aux_probe=None):
        deps = HandlerDeps(store=store, keeper=keeper, registry=registry, llm=llm,
                           roles=roles, report_hook=report_hook,
                           aux_probe=aux_probe,
                           crawl_config=crawl_config or CrawlConfig(), login=login)
        self._handlers: dict[ScanPhase, PhaseHandler] = {}
        for spec in discover_specs():
            cls = _resolve(spec.dotted)
            if spec.phase is ScanPhase.RECON:
                hooks = [_resolve(h) for h in discover_recon_hooks()]
                self._handlers[spec.phase] = cls(deps, hooks=hooks)
            elif spec.phase in (ScanPhase.DETECT, ScanPhase.VERIFY):
                self._handlers[spec.phase] = cls(
                    deps, crawl=self._handlers[ScanPhase.CRAWL])
            else:
                self._handlers[spec.phase] = cls(deps)
        missing = set(ScanPhase) - set(self._handlers)
        if missing:
            raise RuntimeError(f"phase 未注册: {missing}")

    async def execute(self, task: PhaseTask) -> None:
        ctx = ScanContext(scan_id=task.scan_id, target=task.target,
                          store=self._handlers[task.phase].__dict__.get("_deps").store
                          if False else None)  # 见下：ctx 需持有 store/keeper/registry
```

（注：`execute` 需构造 ScanContext(store/keeper/registry)——实现者把 deps 存为 `self._deps` 后
`ctx = ScanContext(scan_id=task.scan_id, target=task.target, store=self._deps.store,
keeper=self._deps.keeper, registry=self._deps.registry)`，再
`await self._handlers[task.phase].handle(ctx, task)`。上面 `if False` 行删除——这是给实现者的
显式标注，防止漏存 `_deps`。）

- [ ] **Step 2: 回归**：`uv run pytest tests/orchestrator tests/service tests/api -q` 全绿；`uv run pytest -q` 全量绿
- [ ] **Step 3: 删除 pipeline.py 中已搬空的旧方法与旧 import**（若 Step 1 是新增而非替换则此步合并）；`phases/__init__.py` 导出 `build_handlers = ScanPipelineExecutor` 别名（可选门面）
- [ ] **Step 4: Commit** `refactor(orchestrator): pipeline 深模块化——分发器 + phases 注册制（行为等价）`

---

### Task 7: runtime 拆三个 wiring

**Files:**
- Create: `src/vulnhound/service/llm_wiring.py`、`login_wiring.py`、`plugins_wiring.py`
- Modify: `src/vulnhound/service/runtime.py`（只组合）
- Test: 既有 `tests/service/*` 全量回归（零新增——等价重构）

**Interfaces:**
- Produces:
  - `llm_wiring.py`：`UNSET/_Unset/LLMOption/_env_int` + `resolve_llm(llm, source) -> LLMClient | None`（搬自现 runtime 40-56 行区 + open_runtime 的解析段）
  - `login_wiring.py`：`login_from_env() -> LoginConfig | None` + `crawl_config_with_logout_guard(cfg, login) -> CrawlConfig`（logout 排除逻辑从 pipeline 构造器迁到装配侧——**语义修正记录**：排除属装配关注点）
  - `plugins_wiring.py`：`assemble_plugins(store, keeper, skills_dir) -> PluginsBundle`（dataclass：skill_library/mcp_registry/tool_registry/plugin_service/aux_probe 方法）
  - `runtime.py`：`ScanRuntime.__init__` 只做 `resolve_llm → login_wiring → plugins_wiring → ScanPipelineExecutor → services`；`start/aclose` 调 `bundle.plugin_service.restore()/bundle.mcp_registry.aclose()`
- 归属：三文件分别 = 智能系/会话系/插件系独占。

- [ ] **Step 1: 逐文件搬移**（机械搬移 + 上述 logout 语义迁移；runtime 变 <90 行）
- [ ] **Step 2: 回归**：`uv run pytest -q` 全绿 + `VH_LAB=1 uv run pytest tests/integration -q` 全绿
- [ ] **Step 3: Commit** `refactor(service): runtime 拆 llm/login/plugins 三 wiring（各自独占领地）`

---

### Task 8: S3 契约治理（CHANGELOG + 指纹锁）

**Files:**
- Create: `src/vulnhound/contracts/CHANGELOG.md`、`tests/contracts/test_fingerprint.py`

- [ ] **Step 1: CHANGELOG 补记历史 + 模板**

```markdown
# 契约变更记录（全局可见——任何分支改契约必须先在本文件登记并独立 PR 先行合入）

格式：`- YYYY-MM-DD | 分支/线 | 变更 | 受影响消费方`
---

- 2026-10-01 | M0 汇合 | 新增 OutboundRequest.scan_id；Store.update_http_trace；save_evidence(finding_id, ev)；
  save/get_approval_request + fail_scan；list_authorizations；GateKeeper.check(ci=) | auth/store/orchestrator/api
- 2026-10-01 | B线 | 新增 contracts/agent_io.py、contracts/skills.py（SkillMeta/SkillContent） | agents/skills
- 2026-10-01 | A线 | OutboundRequest.body/content_type；Param.value；CandidateFinding.trigger_request/matched_param | auth(消费)/engine
- 2026-10-01 | M3 | BaselineResponse.trace_id；CandidateFinding.trace_ids | engine/store(evidence 直连)
- 2026-10-01 | D线 | retesting 迁移矩阵补 phase_done/fail 两行 | orchestrator
- 2026-10-01 | M4 | Store 契约扩展 skills/mcps 注册表持久化方法 | service/plugins
（以上为追溯补记；此后变更逐条先行登记）
```

- [ ] **Step 2: 指纹锁测试**

```python
# tests/contracts/test_fingerprint.py
"""契约指纹：锁 contracts 代码+文档的聚合哈希。

变更契约的正确姿势：独立 PR + CHANGELOG 登记 + 更新 EXPECTED。
指纹红 = 你落后或领先于全局契约，先 rebase/协调，不要硬改。"""
import hashlib
from pathlib import Path

ROOT = Path("src/vulnhound/contracts")
FILES = sorted(p for p in ROOT.rglob("*.py")) + sorted(
    Path("docs/contracts").rglob("*.md"))
EXPECTED = "PENDING"  # 首次运行后填入实际值


def test_contract_fingerprint_locked():
    h = hashlib.sha256()
    for p in FILES:
        h.update(p.read_bytes())
    assert h.hexdigest()[:16] == EXPECTED, (
        f"契约指纹漂移: {h.hexdigest()[:16]} != {EXPECTED}。"
        "若你是有意变更：独立 PR + contracts/CHANGELOG.md 登记 + 更新 EXPECTED。")
```

首次运行取实际值填入 EXPECTED（这一次红→绿循环即"锁基线"）。

- [ ] **Step 3: 跑绿 → Step 4: Commit** `feat(contracts): 变更记录追溯 + 契约指纹锁（S3）`

---

### Task 9: S4 护栏 + 并行重演验收

**Files:**
- Create: `scripts/merge-dryrun.sh`、`scripts/check-markers.sh`、`scripts/replay-parallel.sh`、`.vulnhound/pre-commit`
- Modify: `Makefile`（加 `dryrun/markers/replay` 三个目标）

- [ ] **Step 1: 三个脚本**

```bash
# scripts/merge-dryrun.sh —— 当前分支 vs main 的冲突干跑（红信号前移）
#!/usr/bin/env bash
set -euo pipefail
BR="${1:-$(git branch --show-current)}"
BASE="${2:-main}"
# merge-tree 输出冲突信息到 stderr，退出码非 0 即有冲突
if git merge-tree --write-tree "$BR" "$BASE" >/dev/null 2>/tmp/dryrun.err; then
  echo "OK: $BR ↔ $BASE 无冲突"; exit 0
else
  echo "CONFLICT: $BR ↔ $BASE"; grep -E "CONFLICT" /tmp/dryrun.err | head; exit 1
fi
```

```bash
# scripts/check-markers.sh —— 冲突标记检查（防带标记提交）
#!/usr/bin/env bash
set -euo pipefail
if git grep -lE '^(<<<<<<<|=======|>>>>>>>)' -- . ':!.venv' 2>/dev/null; then
  echo "存在未解决冲突标记"; exit 1
fi
echo "无冲突标记"
```

```bash
# scripts/replay-parallel.sh —— 三特性并行重演验收（教义自我应用证明）
#!/usr/bin/env bash
# 模拟三个特性线：各从 main 切出，各新增一个 handler 文件 + 一个注册文件，
# 依次 merge-tree 进 main——断言全程 0 冲突。
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
TMP=$(mktemp -d)
for line in alpha beta gamma; do
  git branch "replay/$line" main
  git worktree add "$TMP/$line" "replay/$line" -q
  cat > "$TMP/$line/src/vulnhound/orchestrator/phases/registry/${line}_registration.py" <<EOF
from vulnhound.contracts.state import ScanPhase
HANDLERS = []  # 重演占位：真实特性在此注册自己的 phase
EOF
  touch "$TMP/$line/src/vulnhound/orchestrator/phases/${line}_feature.py"
  (cd "$TMP/$line" && git add -A && git commit -qm "feat: $line 特性（重演）")
done
fail=0
for line in alpha beta gamma; do
  git merge-tree --write-tree "replay/$line" main >/dev/null 2>&1 || fail=1
done
# 两两之间也必须无冲突（同名文件互不触碰）
git merge-tree --write-tree replay/alpha replay/beta >/dev/null 2>&1 || fail=1
git worktree remove "$TMP/alpha" --force; git worktree remove "$TMP/beta" --force
git worktree remove "$TMP/gamma" --force
git branch -D replay/alpha replay/beta replay/gamma -q
[ "$fail" -eq 0 ] && echo "PASS: 三特性并行 0 冲突（注册制验收达成）" || { echo "FAIL"; exit 1; }
```

（若 `git merge-tree` 旧语法不合，改用 `git merge-tree <base> <b1> <b2>` 三参形式并适配退出判断——以本机 git 实测为准，验收标准不变。）

`.vulnhound/pre-commit`：调 `scripts/check-markers.sh`；Makefile 加：

```makefile
dryrun:
	bash scripts/merge-dryrun.sh
markers:
	bash scripts/check-markers.sh
replay:
	bash scripts/replay-parallel.sh
```

- [ ] **Step 2: 执行验收**：`make markers && make replay` → PASS
- [ ] **Step 3: Commit** `feat(guardrails): merge-tree 干跑/冲突标记检查/三特性并行重演（S4）`

---

### Task 10: 全量验收 + 文档回写

- [ ] **Step 1: 四连 + 真机**：`uv run pytest -q`（380+ 绿）→ `ruff/pyright/lint-imports` 全绿 → `VH_LAB=1 uv run pytest tests/integration -q` 15/15
- [ ] **Step 2: 文档回写**：boundaries.md 归属矩阵改为指向新文件（Task 结构里的归属矩阵落位）；decoupling-doctrine.md "自我应用"节记录重演结果；spec 里程碑表加注重构完成
- [ ] **Step 3: Commit** `docs: 解耦重构收口——归属矩阵落位/重演验收记录`

---

## Self-Review 记录

1. **Spec 覆盖**：S1=Task 1-7；S3=Task 8；S4=Task 9；验收=Task 9(replay)+Task 10。S2 已先行落地（4447b9d）。无缺口。
2. **占位符扫描**：Task 3/4/5 测试用例标注"装配按既有夹具模式补全"并指名参考文件（tests/auth/test_guard.py 的 Env、tests/engine 的 ScriptedSend、tests/orchestrator 的 FakeLLM）——参考物存在于仓库，非占位；pipeline 分发器中 `if False` 行已显式标注为给实现者的删除项。
3. **类型一致性**：`ScanContext(send_for/engine_ctx)`、`HandlerDeps` 字段、`HandlerSpec(dotted)`、三 wiring 函数名在各任务间已对齐；`ScanPipelineExecutor` 构造签名与现版一致（runtime 零改动）。
