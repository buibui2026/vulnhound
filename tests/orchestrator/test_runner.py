"""ScanRunner 契约测试：审批回路 / probe 执行 / CI fail-closed / 失败路径。"""

import httpx

from vulnhound.contracts.authz import ApprovalDecision, ApprovalRequest, OutboundRequest
from vulnhound.contracts.service_io import StartScanRequest
from vulnhound.orchestrator.runner import ScanRunner
from vulnhound.store.store import SqliteStore


async def _runner(tmp_path, handler, ci=False):
    from vulnhound.orchestrator.executors import ProbeExecutor
    from vulnhound.orchestrator.scheduler import TargetScheduler
    real = SqliteStore(tmp_path / "t.db")
    await real.__aenter__()
    guard = _Guard(real, handler, ci)
    scheduler = TargetScheduler(real, ProbeExecutor(guard))
    runner = ScanRunner(real, guard, scheduler)
    return runner, real, guard, scheduler


class _Guard:
    """真 AuthGuard 的窄封装：便于断言 send 计数。"""

    def __init__(self, real, handler, ci):
        from vulnhound.auth.guard import AuthGuard
        self._real = real
        self._http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        self._guard = AuthGuard(real, self._http, ci=ci, default_rate=1000)
        self.sends: list[OutboundRequest] = []

    async def check(self, req, *, ci=None):
        return await self._guard.check(req, ci=ci)

    async def send(self, req, *, session=None, timeout=30.0):
        self.sends.append(req)
        return await self._guard.send(req, session=session, timeout=timeout)

    async def record_approval(self, decision, req):
        return await self._guard.record_approval(decision, req)

    async def aclose(self):
        await self._http.aclose()


async def _close(runner, real, guard, scheduler):
    await scheduler.shutdown()
    await guard.aclose()
    await real.__aexit__(None, None, None)


def _ok_handler(request):
    return httpx.Response(200, text="<html>dvwa</html>")


async def test_submit_unauthorized_awaits(tmp_path):
    runner, real, guard, scheduler = await _runner(tmp_path, _ok_handler)
    try:
        row = await runner.submit(StartScanRequest(targets=["http://t/"]))
        assert row.state.value == "awaiting_approval"
        assert guard.sends == []  # 零发包
        stored = await real.get_scan(row.id)
        assert stored.error_ctx, "审批单须暂存（error_ctx JSON）"
        ApprovalRequest.model_validate_json(stored.error_ctx)
    finally:
        await _close(runner, real, guard, scheduler)


async def test_approve_then_probe_completes(tmp_path):
    runner, real, guard, scheduler = await _runner(tmp_path, _ok_handler)
    try:
        row = await runner.submit(StartScanRequest(targets=["http://t/"]))
        decision = ApprovalDecision(
            approved=True, approved_check_ids=["sensitive-files"], ttl_days=30)
        final = await runner.approve(row.id, decision)
        assert final.state.value == "authorized"  # 后台模型：approve 只到 authorized
        await scheduler.wait(row.id)
        assert (await real.get_scan(row.id)).state.value == "completed"
        assert len(guard.sends) == 1
        assert guard.sends[0].initiator == "probe" and guard.sends[0].scan_id == row.id
        snap = await real.get_scan(row.id)
        assert snap.state.value == "completed"
        tv = await real.get_trace_timeline(row.id)
        assert any(t.initiator == "probe" for t in tv.http_traces)  # trace 有记录
        assert any(e.to_state.value == "completed" for e in tv.events)
    finally:
        await _close(runner, real, guard, scheduler)


async def test_preauthorized_submit_runs_directly(tmp_path):
    from vulnhound.contracts.authz import AuthorizationRecord
    runner, real, guard, scheduler = await _runner(tmp_path, _ok_handler)
    try:
        await real.save_authorization(AuthorizationRecord(
            target_pattern="http://t/*", allowed_check_ids="all",
            expires_at="2099-01-01T00:00:00", approved_by="api:test"))
        row = await runner.submit(StartScanRequest(targets=["http://t/"]))
        assert row.state.value == "authorized"  # AUTHORIZE 直通（执行在后台）
        await scheduler.wait(row.id)
        assert (await real.get_scan(row.id)).state.value == "completed"
        assert len(guard.sends) == 1
    finally:
        await _close(runner, real, guard, scheduler)


async def test_ci_submit_rejected(tmp_path):
    runner, real, guard, scheduler = await _runner(tmp_path, _ok_handler, ci=True)
    try:
        row = await runner.submit(StartScanRequest(targets=["http://t/"], ci=True))
        assert row.state.value == "rejected"
        assert guard.sends == []
    finally:
        await _close(runner, real, guard, scheduler)


async def test_target_unreachable_fails_with_context(tmp_path):
    def boom(request):
        raise httpx.ConnectError("no route")

    runner, real, guard, scheduler = await _runner(tmp_path, boom)
    try:
        from vulnhound.contracts.authz import AuthorizationRecord
        await real.save_authorization(AuthorizationRecord(
            target_pattern="http://t/*", allowed_check_ids="all",
            expires_at="2099-01-01T00:00:00", approved_by="api:test"))
        row = await runner.submit(StartScanRequest(targets=["http://t/"]))
        await scheduler.wait(row.id)
        row = await real.get_scan(row.id)
        assert row.state.value == "failed"
        snap = await real.get_scan(row.id)
        assert snap.error_ctx and "no route" in snap.error_ctx  # 失败保留上下文
    finally:
        await _close(runner, real, guard, scheduler)


async def test_reject_path_terminal(tmp_path):
    runner, real, guard, scheduler = await _runner(tmp_path, _ok_handler)
    try:
        row = await runner.submit(StartScanRequest(targets=["http://t/"]))
        final = await runner.approve(
            row.id, ApprovalDecision(approved=False, approved_check_ids=[]))
        assert final.state.value == "rejected"
        assert guard.sends == []
    finally:
        await _close(runner, real, guard, scheduler)
