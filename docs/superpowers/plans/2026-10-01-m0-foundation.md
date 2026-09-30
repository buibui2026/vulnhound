# M0 骨架+契约 实施计划

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 交付 M0——契约冻结点 + FastAPI 骨架 + 授权/存储/门卫 + DVWA 靶场，达到验收：契约测试可运行；首扫 DVWA 触发审批；批准后能发包且 http_trace 有记录。

**Architecture:** contracts 包（零依赖，纯 pydantic + Protocol + 状态机纯函数）先行冻结；store（aiosqlite）/ auth（AuthGuard 唯一出站口）/ orchestrator（最小 runner，probe 走 recon phase）/ service / api 分层单向依赖，import-linter 强制。M0 的"发包"= 授权后对目标发一个连通性探测 GET（phase=recon），全程先落 http_trace。

**Tech Stack:** Python 3.12+，uv，pydantic v2，FastAPI + uvicorn，httpx，aiosqlite，pytest + pytest-asyncio，ruff + pyright + import-linter，Docker Compose（DVWA）。

**Spec:** [docs/superpowers/specs/2026-09-30-vulnhound-design.md](../../specs/2026-09-30-vulnhound-design.md)（第 2/4/5/8/13/21 节）+ [docs/contracts/](../../../contracts/README.md)

## Global Constraints

- 依赖规则（import-linter，Task 1 配置即生效）：`api → service → orchestrator → auth → store`；任意模块 → `contracts`；`contracts` 不 import 任何业务模块；无 engine/agents（M1+）。
- fail-closed：未授权/过期/检测项未批准/CI 未预授权 ⇒ **零发包**。
- 不变量 D：`GateKeeper.send` 内部顺序固定 **查清单 → 校验检测项 → 限速 → 先落 http_trace → 发包**。
- 不变量 B：状态迁移只经 `contracts.next_state()` + `store.transition_scan()`（事务内落 scan_events）。
- 环境变量：`VH_DB_PATH`（默认 `~/.vulnhound/vulnhound.db`）、`VH_TARGET_RATE`（默认 5 req/s）、`VH_CI`（=1 时 CI 模式）。
- 提交纪律：每个 Task 至少一次 commit，消息用 conventional commits（feat/test/chore/docs）。
- 测试命令统一：`uv run pytest`；静态检查：`uv run ruff check . && uv run pyright && uv run lint-imports`。

## File Structure

```
pyproject.toml  .python-version  Makefile  .env.example
src/vulnhound/__init__.py
src/vulnhound/contracts/
  __init__.py  state.py  engine.py  results.py  vulndb.py  authz.py
  tools.py  llm.py  rows.py  errors.py  protocols.py  service_io.py
src/vulnhound/store/
  __init__.py  migrations.py  store.py      # migrations 内嵌 SQL，避免散文件
src/vulnhound/auth/
  __init__.py  matcher.py  ratelimit.py  guard.py
src/vulnhound/orchestrator/
  __init__.py  runner.py
src/vulnhound/service/
  __init__.py  scan_service.py  auth_service.py
src/vulnhound/api/
  __init__.py  app.py  deps.py  errors.py  routes_scans.py  routes_authz.py
lab/docker-compose.yml  lab/README.md
tests/
  contracts/test_state_machine.py  contracts/bases.py  contracts/test_importable.py
  store/test_store.py
  auth/test_matcher.py  auth/test_ratelimit.py  auth/test_guard.py
  orchestrator/test_runner.py
  service/test_scan_service.py
  api/test_api.py
  integration/test_m0_e2e.py
```

职责：`contracts/state.py` 状态机纯函数（全系统唯一状态决策点）；`auth/guard.py` 唯一出站口；`store/store.py` 唯一 SQL；`orchestrator/runner.py` 唯一迁移执行者；`api/` 唯一 HTTP 端点。

---

### Task 1: 项目脚手架与工具链

**Files:**
- Create: `pyproject.toml`, `.python-version`, `Makefile`, `.gitignore`, `src/vulnhound/__init__.py`, `tests/test_scaffold.py`
- Create: `src/vulnhound/{contracts,store,auth,orchestrator,service,api}/__init__.py`（空文件，占住包结构）

**Interfaces:**
- Produces: 包名 `vulnhound`（src 布局，uv 可编辑安装）；命令 `uv run pytest / ruff / pyright / lint-imports`。

- [ ] **Step 1: 初始化 uv 项目**

```bash
cd /Users/yangkun/Desktop/Projects_new/vulnhound
uv init --lib --name vulnhound --python 3.12 .
# 删掉 uv init 生成的多余 hello 示例，保留 src 布局
uv add fastapi "uvicorn[standard]" httpx pydantic pydantic-settings aiosqlite
uv add --dev pytest pytest-asyncio ruff pyright import-linter
```

- [ ] **Step 2: 写 pyproject 配置**

```toml
# pyproject.toml 追加（[project] 已由 uv init 生成，requires-python = ">=3.12"）
[tool.pytest.ini_options]
asyncio_mode = "auto"
testpaths = ["tests"]
markers = ["integration: 需要 DVWA 靶场（VH_LAB=1 才跑）"]

[tool.ruff]
line-length = 100
src = ["src", "tests"]

[tool.pyright]
include = ["src"]

[tool.importlinter]
root_packages = ["vulnhound"]
[[tool.importlinter.contracts]]
name = "分层单向依赖"
type = "layers"
layers = ["vulnhound.api","vulnhound.service","vulnhound.orchestrator","vulnhound.auth","vulnhound.store"]

[[tool.importlinter.contracts]]
name = "contracts 零依赖"
type = "independence"
modules = ["vulnhound.contracts"]
```

注意：`layers` 契约允许上层 import 下层；`contracts` 不在 layers 里，人人可 import；`independence` 保证 contracts 不 import 业务包。

- [ ] **Step 3: 写首个冒烟测试**

```python
# tests/test_scaffold.py
import vulnhound.contracts  # noqa: F401  包可导入即脚手架成立


def test_packages_importable():
    import vulnhound.api  # noqa: F401
    import vulnhound.auth  # noqa: F401
    import vulnhound.orchestrator  # noqa: F401
    import vulnhound.service  # noqa: F401
    import vulnhound.store  # noqa: F401
```

- [ ] **Step 4: 运行验证**

Run: `uv run pytest -v && uv run ruff check . && uv run pyright && uv run lint-imports`
Expected: 1 passed；ruff/pyright/lint-imports 零报错。

- [ ] **Step 5: Commit**

```bash
git add -A && git commit -m "chore: M0 脚手架（uv + 工具链 + import-linter 分层契约）"
```

---

### Task 2: contracts 状态机（纯函数 + 迁移矩阵测试）

**Files:**
- Create: `src/vulnhound/contracts/state.py`、`src/vulnhound/contracts/errors.py`
- Test: `tests/contracts/test_state_machine.py`
- Modify: `docs/contracts/02-seam-protocols.md`（§7 枚举补 `AUTHORIZE`）

**Interfaces:**
- Produces: `ScanState/ScanPhase/ScanEvent`（str Enum）、`next_state(current, event) -> ScanState`、`next_phase(current) -> ScanPhase | None`、`IllegalTransition(current, event)`（`errors.py`，继承 `VulnhoundError`）。

- [ ] **Step 1: 写失败测试（全迁移矩阵 + 非法组合）**

```python
# tests/contracts/test_state_machine.py
import pytest
from vulnhound.contracts.errors import IllegalTransition
from vulnhound.contracts.state import ScanEvent, ScanPhase, ScanState, next_phase, next_state


@pytest.mark.parametrize("current,event,target", [
    (ScanState.CREATED, ScanEvent.SUBMIT, ScanState.AWAITING_APPROVAL),
    (ScanState.CREATED, ScanEvent.AUTHORIZE, ScanState.AUTHORIZED),      # 清单内直通
    (ScanState.AWAITING_APPROVAL, ScanEvent.APPROVE, ScanState.AUTHORIZED),
    (ScanState.AWAITING_APPROVAL, ScanEvent.REJECT, ScanState.REJECTED),
    (ScanState.AUTHORIZED, ScanEvent.SCHEDULE, ScanState.RUNNING),
    (ScanState.RUNNING, ScanEvent.PHASE_DONE, ScanState.RUNNING),        # phase 推进，状态不变
    (ScanState.RUNNING, ScanEvent.COMPLETE, ScanState.COMPLETED),
    (ScanState.RUNNING, ScanEvent.FAIL, ScanState.FAILED),
    (ScanState.RUNNING, ScanEvent.PAUSE, ScanState.PAUSED),
    (ScanState.RUNNING, ScanEvent.CANCEL, ScanState.CANCELLED),
    (ScanState.PAUSED, ScanEvent.RESUME, ScanState.RUNNING),
    (ScanState.PAUSED, ScanEvent.CANCEL, ScanState.CANCELLED),
    (ScanState.FAILED, ScanEvent.RETRY, ScanState.RUNNING),
    (ScanState.FAILED, ScanEvent.CANCEL, ScanState.CANCELLED),
    (ScanState.COMPLETED, ScanEvent.RETEST, ScanState.RETESTING),
    (ScanState.RETESTING, ScanEvent.RETEST_DONE, ScanState.COMPLETED),
])
def test_legal_transition(current, event, target):
    assert next_state(current, event) is target


@pytest.mark.parametrize("current,event", [
    (ScanState.CREATED, ScanEvent.COMPLETE),        # 未授权不能完成
    (ScanState.CREATED, ScanEvent.SCHEDULE),        # 未授权不能调度
    (ScanState.REJECTED, ScanEvent.APPROVE),        # 终态不可恢复
    (ScanState.COMPLETED, ScanEvent.PHASE_DONE),    # 完成后无 phase
    (ScanState.AWAITING_APPROVAL, ScanEvent.SCHEDULE),
])
def test_illegal_transition_raises(current, event):
    with pytest.raises(IllegalTransition):
        next_state(current, event)


def test_phase_sequence():
    assert next_phase(ScanPhase.RECON) is ScanPhase.CRAWL
    assert next_phase(ScanPhase.REPORT) is None          # 最后一个 phase
    order, p = [], ScanPhase.RECON
    while p:
        order.append(p); p = next_phase(p)
    assert [x.value for x in order] == ["recon","crawl","analyze","detect","verify","triage","report"]
```

- [ ] **Step 2: 运行确认失败**

Run: `uv run pytest tests/contracts/test_state_machine.py -v`
Expected: FAIL（`ModuleNotFoundError: vulnhound.contracts.state`）

- [ ] **Step 3: 实现**

```python
# src/vulnhound/contracts/errors.py
class VulnhoundError(Exception): ...

class IllegalTransition(VulnhoundError):
    def __init__(self, current: str, event: str):
        super().__init__(f"非法状态迁移: {current} + {event}")
        self.current, self.event = current, event

class AuthorizationDenied(VulnhoundError):
    def __init__(self, reason: str):
        super().__init__(f"授权拒绝: {reason}"); self.reason = reason

class ScanNotFound(VulnhoundError): ...
class TargetUnreachable(VulnhoundError): ...
class PluginError(VulnhoundError): ...
class LLMUnavailable(VulnhoundError): ...
class OutboundError(VulnhoundError): ...
```

```python
# src/vulnhound/contracts/state.py
from enum import Enum
from vulnhound.contracts.errors import IllegalTransition


class ScanState(str, Enum):
    CREATED="created"; AWAITING_APPROVAL="awaiting_approval"; REJECTED="rejected"
    AUTHORIZED="authorized"; RUNNING="running"; PAUSED="paused"; FAILED="failed"
    CANCELLED="cancelled"; COMPLETED="completed"; RETESTING="retesting"


class ScanPhase(str, Enum):
    RECON="recon"; CRAWL="crawl"; ANALYZE="analyze"; DETECT="detect"
    VERIFY="verify"; TRIAGE="triage"; REPORT="report"


class ScanEvent(str, Enum):
    SUBMIT="submit"; AUTHORIZE="authorize"; APPROVE="approve"; REJECT="reject"
    SCHEDULE="schedule"; PHASE_DONE="phase_done"; COMPLETE="complete"; FAIL="fail"
    RETRY="retry"; PAUSE="pause"; RESUME="resume"; CANCEL="cancel"
    RETEST="retest"; RETEST_DONE="retest_done"


_TRANSITIONS: dict[tuple[ScanState, ScanEvent], ScanState] = {
    (ScanState.CREATED, ScanEvent.SUBMIT): ScanState.AWAITING_APPROVAL,
    (ScanState.CREATED, ScanEvent.AUTHORIZE): ScanState.AUTHORIZED,
    (ScanState.AWAITING_APPROVAL, ScanEvent.APPROVE): ScanState.AUTHORIZED,
    (ScanState.AWAITING_APPROVAL, ScanEvent.REJECT): ScanState.REJECTED,
    (ScanState.AUTHORIZED, ScanEvent.SCHEDULE): ScanState.RUNNING,
    (ScanState.RUNNING, ScanEvent.PHASE_DONE): ScanState.RUNNING,
    (ScanState.RUNNING, ScanEvent.COMPLETE): ScanState.COMPLETED,
    (ScanState.RUNNING, ScanEvent.FAIL): ScanState.FAILED,
    (ScanState.RUNNING, ScanEvent.PAUSE): ScanState.PAUSED,
    (ScanState.RUNNING, ScanEvent.CANCEL): ScanState.CANCELLED,
    (ScanState.PAUSED, ScanState.RESUME): ScanState.RUNNING,
    (ScanState.PAUSED, ScanState.CANCEL): ScanState.CANCELLED,
    (ScanState.FAILED, ScanEvent.RETRY): ScanState.RUNNING,
    (ScanState.FAILED, ScanEvent.CANCEL): ScanState.CANCELLED,
    (ScanState.COMPLETED, ScanEvent.RETEST): ScanState.RETESTING,
    (ScanState.RETESTING, ScanEvent.RETEST_DONE): ScanState.COMPLETED,
}

_PHASES = list(ScanPhase)


def next_state(current: ScanState, event: ScanEvent) -> ScanState:
    try:
        return _TRANSITIONS[(current, event)]
    except KeyError:
        raise IllegalTransition(current.value, event.value) from None


def next_phase(current: ScanPhase) -> ScanPhase | None:
    i = _PHASES.index(current)
    return _PHASES[i + 1] if i + 1 < len(_PHASES) else None
```

`contracts/__init__.py` 里 `from vulnhound.contracts.state import ...` 与 `from vulnhound.contracts.errors import ...` 导出。

- [ ] **Step 4: 运行确认通过**

Run: `uv run pytest tests/contracts/test_state_machine.py -v` → 全 PASS

- [ ] **Step 5: 契约文档同步（AUTHORIZE 事件）**

`docs/contracts/02-seam-protocols.md` §7 的 `ScanEvent` 枚举加入 `authorzie`→ 正确拼写 `authorize`，迁移矩阵表加一行 `created | authorize | authorized（清单内目标直通）`。

- [ ] **Step 6: Commit** `git add -A && git commit -m "feat(contracts): 状态机纯函数与迁移矩阵（含 AUTHORIZE 直通）"`

---

### Task 3: contracts 数据类型（引擎域/结果域/漏洞库）

**Files:**
- Create: `src/vulnhound/contracts/engine.py`、`src/vulnhound/contracts/results.py`、`src/vulnhound/contracts/vulndb.py`
- Test: `tests/contracts/test_importable.py`（扩展）

**Interfaces:**
- Produces: `EntryId`、`Param/Entry/SessionInfo/SiteMap/BaselineResponse/CandidateFinding/Verdict`（engine.py）；`Severity/Evidence/Finding`（results.py）；`CheckDef`（vulndb.py）。字段与 [contracts/01](../../../contracts/01-data-contracts.md) 一致。

- [ ] **Step 1: 写失败测试**

```python
# tests/contracts/test_importable.py 追加
import pytest
from pydantic import ValidationError
from vulnhound.contracts.engine import BaselineResponse, CandidateFinding, Entry, Param
from vulnhound.contracts.results import Evidence, Finding
from vulnhound.contracts.vulndb import CheckDef


def _entry(**kw):
    base = dict(id="s1:e1", url="http://t/?id=1", method="GET",
                entry_type="url", params=[Param(name="id", location="query")])
    base.update(kw); return Entry(**base)


def test_entry_literal_validation():
    with pytest.raises(ValidationError):
        _entry(entry_type="websocket")           # 非法枚举必须拒绝


def test_candidate_and_verdict_defaults():
    c = CandidateFinding(id="f1", check_id="sensitive-files", entry_id="s1:e1",
                         evidence_id="ev1", matched_signal="200 .git/HEAD", confidence="high")
    assert c.check_id == "sensitive-files"
    v = BaselineResponse(status=200, elapsed_ms=12.5, body_digest="ab", body_snippet="<html/>")
    assert v.headers == {}


def test_finding_lifecycle_enum():
    f = Finding(id="f1", scan_id="s1", check_id="sensitive-files", entry_id="s1:e1",
                severity="medium", status="candidate")
    assert f.triage_reason is None and f.evidence_ids == []


def test_checkdef_roundtrip():
    d = CheckDef(id="sensitive-files", name="敏感信息泄露", severity="medium",
                 applies_to=["url"], payloads=[".git/HEAD"],
                 detector="detectors.sensitive.SensitiveFilesDetector",
                 verifier="verifiers.sensitive.SensitiveFilesVerifier",
                 remediation="删除敏感文件")
    assert d.cwe is None and d.references == []
```

- [ ] **Step 2: 跑失败** `uv run pytest tests/contracts/test_importable.py -v` → FAIL（模块不存在）

- [ ] **Step 3: 实现**（逐字段照抄 [contracts/01](../../../contracts/01-data-contracts.md) §1/§2/§7 的 pydantic 定义：`EntryId = str`；`Param/Entry/SessionInfo/SiteMap/BaselineResponse/CandidateFinding/Verdict`；`Severity = Literal["critical","high","medium","low"]`、`Evidence/Finding`；`CheckDef`。`contracts/__init__.py` 统一导出。）

- [ ] **Step 4: 跑通过** `uv run pytest tests/contracts/test_importable.py -v` → PASS

- [ ] **Step 5: Commit** `feat(contracts): 引擎域/结果域/漏洞库数据类型`

---

### Task 4: contracts 其余域（授权/工具/LLM/存储行）+ service_io

**Files:**
- Create: `src/vulnhound/contracts/authz.py`、`tools.py`、`llm.py`、`rows.py`、`service_io.py`
- Test: `tests/contracts/test_importable.py`（再追加）

**Interfaces:**
- Produces: `Scope/AuthorizationRecord/ApprovalRequest/ApprovalDecision/OutboundRequest/DenyReason/GuardDecision`（authz.py）；`Permission/ToolCtx/ToolError/ToolResult`（tools.py）；`ToolCall/LLMMessage/Usage/LLMResponse`（llm.py）；`ScanRow/ScanEventRow/HttpTraceRow/AgentTraceRow`（rows.py，`ScanRow.state: ScanState`、`phase: ScanPhase | None`）；`StartScanRequest/ScanRef/ScanSnapshot/TraceView/ApprovalView`（service_io.py）。

- [ ] **Step 1: 写失败测试**

```python
# tests/contracts/test_importable.py 追加
from vulnhound.contracts.authz import AuthorizationRecord, DenyReason, GuardDecision, Scope


def test_authz_record_shape():
    r = AuthorizationRecord(target_pattern="http://localhost:8080/*",
                            allowed_check_ids=["sensitive-files"],
                            expires_at="2026-11-01T00:00:00", approved_by="api:yangkun")
    assert r.scope.max_rate == 5 and r.scope.exclude_paths == []
    assert GuardDecision(allowed=False, deny_reason=DenyReason.CI_MODE).retry_after_ms is None


def test_deny_reason_members():
    assert {m.value for m in DenyReason} >= {"unauthorized","expired","check_not_allowed","ci_mode","rate_limited"}
```

（同样方式覆盖 `ToolResult.ok/truncated` 默认、`LLMResponse.finish_reason` 枚举、`ScanRow` 构造、`StartScanRequest(targets=[...], ci=False)` 默认值——各写一个断言即可。）

- [ ] **Step 2: 跑失败 → Step 3: 照抄 [contracts/01](../../../contracts/01-data-contracts.md) §3–§6 与 [contracts/04](../../../contracts/04-service-api.md) §1 实现 → Step 4: 跑通过**

- [ ] **Step 5: Commit** `feat(contracts): 授权/工具/LLM/存储行/service_io 契约类型`

---

### Task 5: contracts 六接缝 Protocol + 契约测试骨架

**Files:**
- Create: `src/vulnhound/contracts/protocols.py`、`tests/contracts/bases.py`
- Test: `tests/contracts/test_importable.py`（验证 Protocol 可运行时检查）

**Interfaces:**
- Produces: `Detector/Verifier/Tool/LLMClient/Store/GateKeeper`（`typing.Protocol`，签名照 [contracts/02](../../../contracts/02-seam-protocols.md) §1–§6；`EngineCtx` 以最小形态定义：`scan_id/check/session/send`，`send` 类型为 `Callable[[OutboundRequest], Awaitable[BaselineResponse]]`）。`bases.py` 提供 `DetectorContractTest/VerifierContractTest/ToolContractTest/LLMClientContractTest/StoreContractTest/GateKeeperContractTest` 基类（M1+ 实现方继承）。

- [ ] **Step 1: 写失败测试**

```python
# tests/contracts/test_importable.py 追加
from vulnhound.contracts.protocols import GateKeeper, Store


def test_protocols_are_runtime_checkable():
    assert getattr(Store, "__runtime_checkable__", False)
    assert getattr(GateKeeper, "__runtime_checkable__", False)


def test_bases_importable():
    import tests.contracts.bases as b  # noqa: F401
```

（`tests/__init__.py` 与 `tests/contracts/__init__.py` 空文件补上。）

- [ ] **Step 2: 跑失败 → Step 3: 实现 protocols.py（每个 Protocol 加 `@runtime_checkable`；签名逐条照契约文档抄，包括 `Store.transition_scan(scan_id, event: ScanEvent, *, trigger: str, reason: str | None) -> ScanRow` 与 `GateKeeper.send(req, *, session=None, timeout=30.0) -> BaselineResponse`）与 bases.py（每个基类一个 `make_sut()` 抽象方法 + 按契约文档列出的用例名留 `pytest.skip("实现未注册")` 的测试方法）→ Step 4: 跑通过（skipped 计入 skip 数）**

- [ ] **Step 5: 验收检查点**

Run: `uv run pytest tests/contracts -v`
Expected: state_machine 全 PASS；bases 相关 skip；**契约测试套件可运行**（M0 验收第 1 条达成）。

- [ ] **Step 6: Commit** `feat(contracts): 六接缝 Protocol 与契约测试骨架（M0 契约冻结点）`

---

### Task 6: store —— schema 与 SqliteStore（M0 子集）

**Files:**
- Create: `src/vulnhound/store/migrations.py`、`src/vulnhound/store/store.py`
- Test: `tests/store/test_store.py`

**Interfaces:**
- Consumes: `contracts.rows`、`contracts.state`、`contracts.authz`。
- Produces: `SqliteStore(db_path: str | Path)`（async context manager；实现 `Store` 协议 M0 子集：`create_scan/transition_scan/get_scan/list_scans/save_authorization/match_authorizations/revoke_authorization/append_http_trace/get_trace_timeline`）。

- [ ] **Step 1: 写失败测试**

```python
# tests/store/test_store.py
import pytest
from vulnhound.contracts.authz import AuthorizationRecord
from vulnhound.contracts.rows import HttpTraceRow
from vulnhound.contracts.state import ScanEvent, ScanPhase, ScanState
from vulnhound.contracts.protocols import Store
from vulnhound.store.store import SqliteStore


@pytest.fixture
async def store(tmp_path):
    async with SqliteStore(tmp_path / "t.db") as s:
        yield s


async def test_satisfies_store_protocol(store):
    assert isinstance(store, Store)


async def test_create_and_transition(store):
    row = await store.create_scan(target_id="http://t/", requested_checks=["sensitive-files"])
    assert row.state is ScanState.CREATED
    row = await store.transition_scan(row.id, ScanEvent.SUBMIT, trigger="api", reason=None)
    assert row.state is ScanState.AWAITING_APPROVAL
    snap = await store.get_scan(row.id)
    assert snap.state is ScanState.AWAITING_APPROVAL
    with pytest.raises(Exception):
        await store.transition_scan(row.id, ScanEvent.COMPLETE, trigger="api")  # 非法迁移拒绝


async def test_transition_writes_event(store):
    row = await store.create_scan(target_id="http://t/", requested_checks=[])
    await store.transition_scan(row.id, ScanEvent.SUBMIT, trigger="api", reason="miss")
    tv = await store.get_trace_timeline(row.id)
    assert len(tv.events) == 1 and tv.events[0].to_state == ScanState.AWAITING_APPROVAL


async def test_authorization_match_and_revoke(store):
    rec = AuthorizationRecord(target_pattern="http://localhost:8080/*",
                              allowed_check_ids=["sensitive-files"],
                              expires_at="2099-01-01T00:00:00", approved_by="api:test")
    await store.save_authorization(rec)
    hits = await store.match_authorizations("http://localhost:8080/index.php")
    assert len(hits) == 1
    await store.revoke_authorization("http://localhost:8080/*")
    assert await store.match_authorizations("http://localhost:8080/index.php") == []


async def test_http_trace_append_returns_id(store):
    row = await store.create_scan(target_id="http://t/", requested_checks=[])
    t = HttpTraceRow(id="", scan_id=row.id, method="GET", url="http://t/",
                     status=None, latency_ms=None, initiator="probe", finding_id=None)
    tid = await store.append_http_trace(t)
    assert tid
    tv = await store.get_trace_timeline(row.id)
    assert any(x.id == tid for x in tv.http_traces)
```

- [ ] **Step 2: 跑失败** → FAIL（`vulnhound.store.store` 不存在）

- [ ] **Step 3: 实现**

```python
# src/vulnhound/store/migrations.py
SCHEMA_V1 = """
CREATE TABLE IF NOT EXISTS targets(
  id INTEGER PRIMARY KEY, url TEXT UNIQUE NOT NULL, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS authorizations(
  id INTEGER PRIMARY KEY, target_pattern TEXT NOT NULL, scope_json TEXT NOT NULL,
  allowed_check_ids_json TEXT NOT NULL, expires_at TEXT NOT NULL,
  approved_by TEXT NOT NULL, notes TEXT);
CREATE TABLE IF NOT EXISTS scans(
  id TEXT PRIMARY KEY, target_id TEXT NOT NULL, state TEXT NOT NULL,
  phase TEXT, requested_checks_json TEXT NOT NULL,
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL, error_ctx TEXT);
CREATE TABLE IF NOT EXISTS scan_events(
  id INTEGER PRIMARY KEY AUTOINCREMENT, scan_id TEXT NOT NULL,
  from_state TEXT NOT NULL, to_state TEXT NOT NULL, phase TEXT,
  trigger TEXT NOT NULL, reason TEXT, ts TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS http_trace(
  id TEXT PRIMARY KEY, scan_id TEXT NOT NULL, method TEXT NOT NULL, url TEXT NOT NULL,
  status INTEGER, latency_ms REAL, initiator TEXT NOT NULL,
  finding_id TEXT, ts TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS findings(
  id TEXT PRIMARY KEY, scan_id TEXT NOT NULL, check_id TEXT NOT NULL, entry_id TEXT NOT NULL,
  severity TEXT NOT NULL, cwe TEXT, status TEXT NOT NULL, triage_reason TEXT);
CREATE TABLE IF NOT EXISTS evidence(
  id TEXT PRIMARY KEY, finding_id TEXT NOT NULL, request_snippet TEXT,
  response_snippet TEXT, poc_steps_json TEXT, http_trace_ids_json TEXT);
CREATE TABLE IF NOT EXISTS agent_traces(
  id TEXT PRIMARY KEY, scan_id TEXT NOT NULL, role TEXT NOT NULL,
  messages_digest TEXT, tool_calls_json TEXT, tokens_in INTEGER, tokens_out INTEGER,
  output_digest TEXT, ts TEXT NOT NULL);
"""
```

`store.py` 要点（实现全部用 `aiosqlite`，单连接 + `asyncio.Lock` 串行化写）：
- `__aenter__`：打开连接、`PRAGMA journal_mode=WAL`、执行 `SCHEMA_V1`；`__aexit__` 关闭。
- `create_scan`：`id = uuid4().hex[:12]`，state=CREATED，落 targets（INSERT OR IGNORE）。
- `transition_scan`：**同一事务内** ①读当前行 ②`next_state(cur, event)`（非法→`IllegalTransition`，回滚）③UPDATE scans(state/phase/updated_at) ④INSERT scan_events。phase 推进由调用方在 `transition_scan(scan_id, PHASE_DONE, ..., phase=ScanPhase.CRAWL)` 可选参数里传入并一并落库（方法签名允许 `phase: ScanPhase | None = None` 覆盖）。
- `match_authorizations`：读全部未删除记录，`expires_at > now` 的留在结果里（过期判定交给 auth 模块的 matcher，store 只做 pattern 匹配：`fnmatch(url, pattern)`）。
- `append_http_trace`：`id` 为空则生成 `uuid4().hex[:12]`，INSERT 后返回。
- `get_trace_timeline`：三查询拼 `TraceView`。

- [ ] **Step 4: 跑通过** `uv run pytest tests/store -v` → PASS（含非法迁移回滚断言）

- [ ] **Step 5: Commit** `feat(store): SQLite 存储与事务性状态迁移（WAL/单写者）`

---

### Task 7: auth —— 授权匹配器（负向安全测试）

**Files:**
- Create: `src/vulnhound/auth/matcher.py`
- Test: `tests/auth/test_matcher.py`

**Interfaces:**
- Consumes: `contracts.authz.AuthorizationRecord`。
- Produces: `AuthorizationMatcher`：`match(records: list[AuthorizationRecord], url: str, *, check_id: str | None, now: datetime, ci: bool) -> MatchResult`；`MatchResult(allowed: bool, record: AuthorizationRecord | None, deny: DenyReason | None)`。

- [ ] **Step 1: 写失败测试**

```python
# tests/auth/test_matcher.py
from datetime import datetime, timedelta
from vulnhound.contracts.authz import AuthorizationRecord, DenyReason
from vulnhound.auth.matcher import AuthorizationMatcher

NOW = datetime(2026, 10, 1, 12, 0, 0)
M = AuthorizationMatcher()
REC = AuthorizationRecord(target_pattern="http://localhost:8080/*",
                          allowed_check_ids=["sensitive-files"],
                          expires_at=(NOW + timedelta(days=1)).isoformat(), approved_by="api:t")


def test_hit_and_allowed():
    r = M.match([REC], "http://localhost:8080/vulnerabilities/", check_id="sensitive-files", now=NOW, ci=False)
    assert r.allowed and r.deny is None


def test_unauthorized():
    r = M.match([], "http://evil.com/", check_id=None, now=NOW, ci=False)
    assert not r.allowed and r.deny is DenyReason.UNAUTHORIZED


def test_expired():
    rec = REC.model_copy(update={"expires_at": (NOW - timedelta(days=1)).isoformat()})
    r = M.match([rec], "http://localhost:8080/", check_id=None, now=NOW, ci=False)
    assert r.deny is DenyReason.EXPIRED


def test_check_not_allowed():
    r = M.match([REC], "http://localhost:8080/", check_id="sqli-error", now=NOW, ci=False)
    assert r.deny is DenyReason.CHECK_NOT_ALLOWED


def test_ci_mode_fail_closed():
    r = M.match([], "http://localhost:8080/", check_id=None, now=NOW, ci=True)
    assert r.deny is DenyReason.CI_MODE


def test_all_keyword_needs_explicit():
    rec = REC.model_copy(update={"allowed_check_ids": "all"})
    assert M.match([rec], "http://localhost:8080/", check_id="sqli-error", now=NOW, ci=False).allowed
```

- [ ] **Step 2: 跑失败 → Step 3: 实现**（顺序即契约：①CI 且无命中 → `CI_MODE`；②pattern `fnmatch` 无命中 → `UNAUTHORIZED`；③`expires_at <= now` → `EXPIRED`；④`check_id` 不在白名单且白名单非 `"all"` → `CHECK_NOT_ALLOWED`；⑤全过 → allowed，返回记录供限速参数用）→ **Step 4: 跑通过 → Step 5: Commit** `feat(auth): 授权清单匹配器（fail-closed 五分支）`

---

### Task 8: auth —— 令牌桶限速

**Files:**
- Create: `src/vulnhound/auth/ratelimit.py`
- Test: `tests/auth/test_ratelimit.py`

**Interfaces:**
- Produces: `TokenBucket(rate: float, capacity: int | None = None)`：`async acquire() -> int`（返回等待毫秒数，内部 `await asyncio.sleep`）。

- [ ] **Step 1: 失败测试**（`capacity=2, rate=10`：前两次 `acquire()` 立即返回 0；第三次 ≤ 150ms 且 > 0——用 `monkeypatch` 把 `asyncio.sleep` 换成记录调用避免真等待）
- [ ] **Step 2: 跑失败 → Step 3: 实现**（经典令牌桶：`tokens` 随时间回填，`last_refill` 时间戳；`acquire` 不足则 `wait = (1 - tokens) / rate` 秒，sleep 后放行）
- [ ] **Step 4: 跑通过 → Step 5: Commit** `feat(auth): per-target 令牌桶限速`

---

### Task 9: auth —— AuthGuard（唯一出站口，不变量 D 的实现处）

**Files:**
- Create: `src/vulnhound/auth/guard.py`
- Test: `tests/auth/test_guard.py`

**Interfaces:**
- Consumes: `AuthorizationMatcher`、`TokenBucket`、`Store` 协议。
- Produces: `AuthGuard(store, http: httpx.AsyncClient, *, ci: bool = False, default_rate: int = 5)`，实现 `GateKeeper` 协议：`check(req) -> GuardDecision`、`send(req, *, session=None, timeout=30.0) -> BaselineResponse`。

- [ ] **Step 1: 写失败测试（顺序断言是核心）**

```python
# tests/auth/test_guard.py
import httpx, pytest
from vulnhound.contracts.authz import AuthorizationRecord, OutboundRequest
from vulnhound.contracts.errors import AuthorizationDenied
from vulnhound.contracts.rows import HttpTraceRow
from vulnhound.store.store import SqliteStore


class SpyStore:  # 记录调用顺序，验证"先 trace 后发包"
    def __init__(self, real): self.real, self.calls = real, []
    async def append_http_trace(self, row):
        self.calls.append("trace"); return await self.real.append_http_trace(row)


async def _env(tmp_path, handler, ci=False):
    real = SqliteStore(tmp_path / "t.db"); await real.__aenter__()
    spy = SpyStore(real)
    transport = httpx.MockTransport(handler)
    guard = AuthGuard(spy, httpx.AsyncClient(transport=transport), ci=ci, default_rate=1000)
    return guard, spy


async def test_send_order_trace_before_packet(tmp_path):
    sent = []
    def handler(request):
        sent.append("packet"); return httpx.Response(200, text="<html>ok</html>")
    guard, spy = await _env(tmp_path, handler)
    await guard._store.real.save_authorization(AuthorizationRecord(
        target_pattern="http://t/*", allowed_check_ids="all",
        expires_at="2099-01-01T00:00:00", approved_by="api:test"))
    resp = await guard.send(OutboundRequest(url="http://t/", method="GET", initiator="probe"))
    assert resp.status == 200 and resp.body_snippet.startswith("<html>")
    assert spy.calls == ["trace"] and sent == ["packet"]      # 先 trace 后发包
    assert sent[0] == "packet" and spy.calls[0] == "trace"


async def test_unauthorized_never_sends(tmp_path):
    sent = []
    def handler(request):
        sent.append(1); return httpx.Response(200)
    guard, _ = await _env(tmp_path, handler)
    with pytest.raises(AuthorizationDenied) as ei:
        await guard.send(OutboundRequest(url="http://evil/", method="GET", initiator="probe"))
    assert ei.value.reason == "unauthorized" and sent == []   # 零发包


async def test_ci_mode_denies_without_interaction(tmp_path):
    guard, _ = await _env(tmp_path, lambda r: httpx.Response(200), ci=True)
    with pytest.raises(AuthorizationDenied) as ei:
        await guard.send(OutboundRequest(url="http://t/", method="GET", initiator="probe"))
    assert ei.value.reason == "ci_mode"


async def test_check_returns_decision_without_sending(tmp_path):
    guard, _ = await _env(tmp_path, lambda r: httpx.Response(200))
    d = await guard.check(OutboundRequest(url="http://x/", method="GET", initiator="probe"))
    assert d.allowed is False and d.deny_reason is not None
```

- [ ] **Step 2: 跑失败 → Step 3: 实现**

`guard.py` 要点：
- `send()` 内部顺序硬编码：①`matcher.match(store.match_authorizations(url), url, check_id, now, ci)` → 拒绝抛 `AuthorizationDenied(deny.value)`；②按命中记录的 `scope.max_rate` 取/建 `TokenBucket`（按 target origin 键缓存），`await bucket.acquire()`；③**先** `trace_id = await store.append_http_trace(HttpTraceRow(id="", scan_id=req.scan_id 或 "", ...initiator=req.initiator))`；④`await self._http.request(...)`（带 session cookies/headers、timeout）；⑤把响应转 `BaselineResponse`（digest=sha256(body)[:16]，snippet 截 4KB）返回。
- `OutboundRequest` 需补 `scan_id: str = ""` 字段（contracts/authz.py 小改 + 文档同步——契约变更纪律执行点）。
- `check()` 只做 ①，不发包不落 trace。

- [ ] **Step 4: 跑通过 → Step 5: Commit** `feat(auth): AuthGuard 唯一出站口（先落 trace 再发包 + fail-closed）`

---

### Task 10: orchestrator —— ScanRunner（M0 最小执行：probe 走 recon phase）

**Files:**
- Create: `src/vulnhound/orchestrator/runner.py`
- Test: `tests/orchestrator/test_runner.py`

**Interfaces:**
- Consumes: `Store`、`GateKeeper`、`next_state/ScanEvent/ScanPhase`、`StartScanRequest/ApprovalDecision`。
- Produces: `ScanRunner(store, keeper)`：
  - `async submit(req: StartScanRequest) -> ScanRow`（建 scan → 查授权：命中→`AUTHORIZE` 直通并立即 `_run`；未命中且 `req.ci`→`REJECT`；否则 `SUBMIT` → awaiting，落 `ApprovalRequest` 到 scan 行 `error_ctx` 字段暂存或内存表——M0 用 `scans.error_ctx` 存 JSON 简化，M1 迁正式字段）。
  - `async approve(scan_id, decision: ApprovalDecision) -> ScanRow`（写授权清单 → `APPROVE` → `SCHEDULE` → `_run`）。
  - `async _run(scan_id)`：`transition(SCHEDULE)`→running(phase=recon) → 对目标发一个 `keeper.send(GET target_root, initiator="probe", scan_id=scan_id)` → `PHASE_DONE` → `COMPLETE`。异常 → `FAIL`（error_ctx 记录）。
  - `async cancel(scan_id)`。

- [ ] **Step 1: 写失败测试**（三个用例，keeper 用假的：记录 send 调用）
  1. `test_submit_unauthorized_awaits`：无授权 → state=awaiting_approval，零 send。
  2. `test_approve_then_probe_completes`：approve（写清单）→ 最终 completed；fake keeper 断言恰好 1 次 send、`initiator=="probe"`、URL=target；scan phase 推进 recon→（PHASE_DONE）→completed；`get_trace_timeline` 有 ≥1 trace。
  3. `test_ci_submit_rejected`：`ci=True` 无授权 → rejected，零 send。
- [ ] **Step 2: 跑失败 → Step 3: 实现 → Step 4: 跑通过**（runner 全部迁移走 `store.transition_scan`，不直接 UPDATE）
- [ ] **Step 5: Commit** `feat(orchestrator): ScanRunner——审批回路与 probe 执行（recon phase）`

---

### Task 11: service —— 用例层

**Files:**
- Create: `src/vulnhound/service/scan_service.py`、`src/vulnhound/service/auth_service.py`
- Test: `tests/service/test_scan_service.py`

**Interfaces:**
- Consumes: `ScanRunner`、`Store`。
- Produces: `ScanService.start_scan(req)->ScanRef`、`approve(scan_id, decision)->ScanRef`、`get_scan(scan_id)->ScanSnapshot`、`get_trace(scan_id)->TraceView`；`AuthService.list/create/revoke`。

- [ ] **Step 1: 失败测试**（tmp SqliteStore + fake runner：start→ScanRef.state==awaiting_approval；approve→authorized/completed 路径由 fake 决定；`get_scan` 拼出 findings_summary 空 dict；`ScanNotFound` 冒泡）
- [ ] **Step 2: 跑失败 → Step 3: 实现（薄编排，无逻辑分支 beyond 异常传播）→ Step 4: 跑通过 → Step 5: Commit** `feat(service): Scan/Auth 用例层`

---

### Task 12: api —— FastAPI 骨架（审批端点 + authorizations CRUD）

**Files:**
- Create: `src/vulnhound/api/app.py`、`deps.py`、`errors.py`、`routes_scans.py`、`routes_authz.py`
- Test: `tests/api/test_api.py`

**Interfaces:**
- Consumes: `ScanService/AuthService`、异常体系。
- Produces: `create_app(store, keeper) -> FastAPI`（`python -m uvicorn vulnhound.api.app:create_app --factory` 可跑）；路由表见 [modules/01-api](../../../modules/01-api.md) M0 子集；错误映射 `AuthorizationDenied→403、ScanNotFound→404、IllegalTransition→409、TargetUnreachable→502、未捕获→500`。

- [ ] **Step 1: 写失败测试（httpx ASGITransport + tmp store + real guard(MockTransport)）**

```python
# tests/api/test_api.py 关键断言
async def test_m0_flow_via_api(tmp_path):
    app, _ = build_app(tmp_path)             # fixture: 真 store + MockTransport guard（放行 http://t/* 需先审批）
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as c:
        r = await c.post("/scans", json={"targets": ["http://t/"]})
        assert r.status_code == 202
        sid = r.json()["scan_id"]; assert r.json()["state"] == "awaiting_approval"
        av = await c.get(f"/scans/{sid}/approval")
        assert av.status_code == 200 and av.json()["request"]["target"] == "http://t/"
        ap = await c.post(f"/scans/{sid}/approve",
                          json={"approved": True, "approved_check_ids": ["sensitive-files"], "ttl_days": 30})
        assert ap.status_code == 200 and ap.json()["state"] in {"authorized", "running", "completed"}
        for _ in range(20):
            st = (await c.get(f"/scans/{sid}")).json()
            if st["state"] == "completed": break
            await asyncio.sleep(0.05)
        assert st["state"] == "completed"
        tr = await c.get(f"/scans/{sid}/trace")
        assert len(tr.json()["http_traces"]) >= 1            # M0 验收第 3 条
```

（另测：`GET /scans`、`POST /authorizations` 预授权后 start 直接 completed、拒绝路径 → rejected、404/409 映射。）

- [ ] **Step 2: 跑失败 → Step 3: 实现**（`app.py`：`create_app()` 组装 lifespan 开关 store；`errors.py`：`@app.exception_handler(VulnhoundError)` 分型映射；routes 薄调 service）→ **Step 4: 跑通过 → Step 5: 手动冒烟** `uv run uvicorn vulnhound.api.app:create_app --factory --port 8000` + `curl -X POST localhost:8000/scans -d '{"targets":["http://t/"]}' -H 'content-type: application/json'` → **Step 6: Commit** `feat(api): FastAPI 骨架——审批回路/授权 CRUD/trace 查询`

---

### Task 13: lab —— DVWA 靶场

**Files:**
- Create: `lab/docker-compose.yml`、`lab/README.md`、根 `Makefile`（lab-up/lab-down/lab-logs）
- Modify: `.env.example`（`VH_DB_PATH`、`VH_TARGET_RATE`、`VH_CI`）

**Interfaces:**
- Produces: `make lab-up` 起 DVWA（`vulnerables/web-dvwa`，端口 8080）并等待就绪；`make lab-down`。

- [ ] **Step 1: docker-compose**

```yaml
# lab/docker-compose.yml
services:
  dvwa:
    image: vulnerables/web-dvwa:latest
    ports: ["8080:80"]
    restart: unless-stopped
```

```makefile
# Makefile
lab-up:
	docker compose -f lab/docker-compose.yml up -d
	@until curl -sf http://localhost:8080/login.php >/dev/null; do sleep 1; done; echo "DVWA ready"
lab-down:
	docker compose -f lab/docker-compose.yml down
```

- [ ] **Step 2: 验证** `make lab-up && curl -s -o /dev/null -w "%{http_code}" http://localhost:8080/login.php` → 200
- [ ] **Step 3: Commit** `chore(lab): DVWA 靶场与 Makefile`

---

### Task 14: M0 端到端验收（真靶场）+ 收尾

**Files:**
- Create: `tests/integration/test_m0_e2e.py`
- Modify: `docs/superpowers/specs/2026-09-30-vulnhound-design.md`（M0 行打勾标注完成）

**Interfaces:**
- Consumes: 全部前置任务。

- [ ] **Step 1: 写集成测试（`@pytest.mark.integration`，`VH_LAB=1` 才跑；guard 用真 httpx 打 localhost:8080）**

```python
# tests/integration/test_m0_e2e.py 核心断言（对 DVWA）
# 1) POST /scans {"targets":["http://localhost:8080/"]} → awaiting_approval（触发审批 ✓）
# 2) GET /scans/{id}/approval 返回审批单（含检测项目录）
# 3) POST /scans/{id}/approve → 轮询至 completed
# 4) GET /scans/{id}/trace：存在 http_trace，initiator=="probe"，status==200（发包且留痕 ✓）
# 5) 全程未授权时（新目标 http://localhost:9999）→ rejected 且无 trace
```

- [ ] **Step 2: 跑** `VH_LAB=1 uv run pytest tests/integration -v` → PASS（三条 M0 验收全中）
- [ ] **Step 3: 全量门禁** `uv run pytest && uv run ruff check . && uv run pyright && uv run lint-imports` → 全绿
- [ ] **Step 4: Commit** `test: M0 端到端验收（DVWA 审批→发包→trace）`
- [ ] **Step 5: 验收清单勾选**（对照 spec M0 行：①契约测试可运行 ✓ Task 5；②首扫触发审批 ✓ Task 14；③批准后发包+trace ✓ Task 14）

---

## Self-Review 记录

1. **Spec 覆盖**：M0 内容五件套（contracts/FastAPI 骨架/store/AuthGuard+HTTP client/DVWA lab）分别对应 Task 2–5 / 12 / 6 / 7–9 / 13；三条验收对应 Task 5 / 14 / 14。spec 第 4 节依赖规则由 Task 1 import-linter 常态化。**未覆盖项**：`GET /scans/{id}/trace` 的 FindingChain 分支（M1 有 finding 后才有意义）——有意留白。
2. **占位符**：无 TBD/TODO；Task 3/4/11 的"照抄契约文档"给出了精确来源段落与验收测试，非占位。
3. **类型一致性**：`GateKeeper.send` 的 `OutboundRequest.scan_id` 在 Task 9 补充并同步契约文档（契约变更纪律样例）；`transition_scan` 的可选 `phase` 参数在 Task 6 定义、Task 10 消费，签名一致。
