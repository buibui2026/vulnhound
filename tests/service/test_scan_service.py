"""service 用例层测试：薄编排 + 异常传播 + 快照组装。"""

import asyncio

import pytest

from vulnhound.contracts.errors import ScanNotFound
from vulnhound.contracts.service_io import StartScanRequest
from vulnhound.orchestrator.executors import ProbeExecutor
from vulnhound.orchestrator.runner import ScanRunner
from vulnhound.orchestrator.scheduler import TargetScheduler
from vulnhound.service.auth_service import AuthService
from vulnhound.service.scan_service import ScanService
from vulnhound.store.store import SqliteStore


class GuardStub:
    """最小 keeper stub：check 全拒（带原因），send 不被调用。"""

    def __init__(self):
        from vulnhound.contracts.authz import DenyReason, GuardDecision
        self._d = GuardDecision(allowed=False, deny_reason=DenyReason.UNAUTHORIZED)

    async def check(self, req, *, ci=None):
        return self._d

    async def send(self, req, *, session=None, timeout=30.0):
        raise AssertionError("service 测试不应发包")

    async def record_approval(self, decision, req):
        from vulnhound.contracts.authz import AuthorizationRecord
        return AuthorizationRecord(
            target_pattern=req.target + "*", allowed_check_ids=decision.approved_check_ids,
            expires_at="2099-01-01T00:00:00", approved_by="api:stub")


@pytest.fixture
async def make_svc(tmp_path):
    """工厂：默认 stub guard（审批路径）；控制操作用例注入执行器。"""
    made = []

    async def _make(executor=None, guard=None):
        real = SqliteStore(tmp_path / "t.db")
        await real.__aenter__()
        g = guard or GuardStub()
        scheduler = TargetScheduler(real, executor or ProbeExecutor(g))
        runner = ScanRunner(real, g, scheduler)
        svc = ScanService(real, runner)
        made.append((scheduler, real))
        return svc, runner, real

    yield _make
    for scheduler, real in made:
        await scheduler.shutdown()
        await real.__aexit__(None, None, None)


@pytest.fixture
async def env(make_svc):
    svc, runner, real = await make_svc()
    yield svc, real


async def test_start_scan_awaits(env):
    svc, _ = env
    ref = await svc.start_scan(StartScanRequest(targets=["http://t/"]))
    assert ref.state.value == "awaiting_approval"


async def test_approve_reject_path(env):
    svc, _ = env
    from vulnhound.contracts.authz import ApprovalDecision
    ref = await svc.start_scan(StartScanRequest(targets=["http://t/"]))
    final = await svc.approve(
        ref.scan_id, ApprovalDecision(approved=False, approved_check_ids=[]))
    assert final.state.value == "rejected"


async def test_get_scan_snapshot(env):
    svc, _ = env
    ref = await svc.start_scan(StartScanRequest(targets=["http://t/"]))
    snap = await svc.get_scan(ref.scan_id)
    assert snap.scan_id == ref.scan_id and snap.target == "http://t/"
    assert snap.findings_summary == {} and snap.state is not None


async def test_get_scan_not_found_propagates(env):
    svc, _ = env
    with pytest.raises(ScanNotFound):
        await svc.get_scan("nope")


async def test_get_trace_view(env):
    svc, _ = env
    ref = await svc.start_scan(StartScanRequest(targets=["http://t/"]))
    tv = await svc.get_trace(ref.scan_id)
    assert tv.scan_id == ref.scan_id
    assert any(e.to_state.value == "awaiting_approval" for e in tv.events)


async def test_get_approval_view(env):
    svc, _ = env
    from vulnhound.contracts.service_io import ApprovalView
    ref = await svc.start_scan(StartScanRequest(targets=["http://t/"]))
    view = await svc.get_approval(ref.scan_id)
    assert isinstance(view, ApprovalView)
    assert view.request.target == "http://t/"


async def test_auth_service_crud(env):
    _, real = env
    from vulnhound.contracts.authz import AuthorizationRecord
    svc = AuthService(real)
    rec = AuthorizationRecord(
        target_pattern="http://x/*", allowed_check_ids=["sensitive-files"],
        expires_at="2099-01-01T00:00:00", approved_by="api:test")
    await svc.create(rec)
    assert (await svc.list_())[0].target_pattern == "http://x/*"
    await svc.revoke("http://x/*")
    assert await svc.list_() == []


# —— D 线新增用例：控制操作 / 快照组装 / 取证链 ——


class NoopExecutor:
    """全 phase 空跑（不发不收）。"""

    async def execute(self, task):
        return None


class AllowGuard(GuardStub):
    """清单全中：start_scan 走 AUTHORIZE 直通。"""

    async def check(self, req, *, ci=None):
        from vulnhound.contracts.authz import GuardDecision
        return GuardDecision(allowed=True)


class ReconGated:
    """recon 挂起直到放行（pause 边界确定性）。"""

    def __init__(self):
        self.entered = asyncio.Event()
        self.release = asyncio.Event()

    async def execute(self, task):
        if task.phase.value == "recon":
            self.entered.set()
            await self.release.wait()


async def test_pause_resume_snapshot(make_svc):
    from vulnhound.contracts.state import ScanState

    ex = ReconGated()
    svc, runner, _ = await make_svc(executor=ex, guard=AllowGuard())
    ref = await svc.start_scan(StartScanRequest(targets=["http://t/"]))
    await ex.entered.wait()

    pause_task = asyncio.create_task(svc.pause(ref.scan_id))
    await asyncio.sleep(0)
    ex.release.set()
    snap = await asyncio.wait_for(pause_task, timeout=2)
    assert snap.state is ScanState.PAUSED
    assert snap.phase.value == "crawl"  # 断点
    assert snap.findings_summary == {}

    await svc.resume(ref.scan_id)
    await runner.scheduler.wait(ref.scan_id)
    assert (await svc.get_scan(ref.scan_id)).state is ScanState.COMPLETED


async def test_get_scan_assembles_summary_and_progress(make_svc):
    from vulnhound.contracts.results import Finding
    from vulnhound.contracts.rows import HttpTraceRow
    from vulnhound.contracts.service_io import StartScanRequest

    svc, _, real = await make_svc(executor=NoopExecutor(), guard=AllowGuard())
    ref = await svc.start_scan(StartScanRequest(targets=["http://t/"]))  # 直通 authorized
    for i in range(2):
        await real.append_http_trace(HttpTraceRow(
            id=f"tr{i}", scan_id=ref.scan_id, method="GET", url="http://t/x",
            status=200, latency_ms=1.0, initiator="probe", finding_id=None,
            ts="2026-01-01T00:00:00+00:00"))
    await real.upsert_finding(Finding(
        id="f1", scan_id=ref.scan_id, check_id="sensitive-files", entry_id="e1",
        severity="high", status="verified"))
    await real.upsert_finding(Finding(
        id="f2", scan_id=ref.scan_id, check_id="sqli-error", entry_id="e2",
        severity="critical", status="confirmed"))

    snap = await svc.get_scan(ref.scan_id)
    assert snap.findings_summary == {"verified": 1, "confirmed": 1}
    assert snap.progress["requests_sent"] == 2
    assert isinstance(snap.progress["phases_done"], int)


async def test_retest_returns_ref(make_svc):
    from vulnhound.contracts.service_io import StartScanRequest

    svc, runner, _ = await make_svc(executor=NoopExecutor(), guard=AllowGuard())
    ref = await svc.start_scan(StartScanRequest(targets=["http://t/"]))
    await runner.scheduler.wait(ref.scan_id)

    retest_ref = await svc.retest(ref.scan_id)
    assert retest_ref.scan_id == ref.scan_id
    assert retest_ref.state.value in {"retesting", "running", "completed"}
    await runner.scheduler.wait(ref.scan_id)
    assert (await svc.get_scan(ref.scan_id)).state.value == "completed"


async def test_get_finding_chain(make_svc):
    from vulnhound.contracts.results import Evidence, Finding
    from vulnhound.contracts.rows import HttpTraceRow
    from vulnhound.contracts.service_io import StartScanRequest

    svc, _, real = await make_svc(executor=NoopExecutor())
    ref = await svc.start_scan(StartScanRequest(targets=["http://t/"]))
    await real.append_http_trace(HttpTraceRow(
        id="tr1", scan_id=ref.scan_id, method="GET", url="http://t/.git/config",
        status=200, latency_ms=3.0, initiator="detector:sensitive-files",
        finding_id="f1", ts="2026-01-01T00:00:00+00:00"))
    await real.upsert_finding(Finding(
        id="f1", scan_id=ref.scan_id, check_id="sensitive-files", entry_id="e1",
        severity="high", status="confirmed", triage_reason="代码可读，路径已知"))
    await real.save_evidence("f1", Evidence(
        id="ev1", request_snippet="GET /.git/config", response_snippet="[core]",
        poc_steps=["curl http://t/.git/config"], http_trace_ids=["tr1"]))

    chain = await svc.get_finding_chain("f1")
    assert chain.finding.check_id == "sensitive-files"
    assert chain.evidence[0].id == "ev1"
    assert chain.http_traces[0].id == "tr1"
    assert chain.triage == "代码可读，路径已知"


async def test_list_scans_snapshots(make_svc):
    from vulnhound.contracts.service_io import StartScanRequest

    svc, _, _ = await make_svc(executor=NoopExecutor())
    a = await svc.start_scan(StartScanRequest(targets=["http://a/"]))
    b = await svc.start_scan(StartScanRequest(targets=["http://b/"]))
    snaps = await svc.list_scans()
    ids = {s.scan_id for s in snaps}
    assert {a.scan_id, b.scan_id} <= ids
    assert all(s.findings_summary is not None for s in snaps)
