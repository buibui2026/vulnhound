"""service 用例层测试：薄编排 + 异常传播 + 快照组装。"""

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
async def env(tmp_path):
    real = SqliteStore(tmp_path / "t.db")
    await real.__aenter__()
    guard = GuardStub()
    scheduler = TargetScheduler(real, ProbeExecutor(guard))
    runner = ScanRunner(real, guard, scheduler)
    svc = ScanService(real, runner)
    yield svc, real
    await scheduler.shutdown()
    await real.__aexit__(None, None, None)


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
