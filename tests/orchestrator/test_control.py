"""ScanRunner 控制操作测试：pause/resume/cancel/retry/retest（协作式边界控制）。

pause/cancel 在 phase 边界生效；断点 = 下一个未完成 phase。
"""

import asyncio

import pytest

from vulnhound.contracts.authz import (
    ApprovalDecision,
    AuthorizationRecord,
    DenyReason,
    GuardDecision,
)
from vulnhound.contracts.errors import IllegalTransition
from vulnhound.contracts.service_io import StartScanRequest
from vulnhound.orchestrator.executors import ProbeExecutor
from vulnhound.orchestrator.runner import ScanRunner
from vulnhound.orchestrator.scheduler import PhaseTask, TargetScheduler
from vulnhound.store.store import SqliteStore


class GuardStub:
    """清单判定可配；send 只计数（默认命中清单走直通）。"""

    def __init__(self, deny: bool = False):
        self._deny = deny
        self.sends = 0

    async def check(self, req, *, ci=None):
        if self._deny:
            return GuardDecision(allowed=False, deny_reason=DenyReason.UNAUTHORIZED)
        return GuardDecision(allowed=True)

    async def send(self, req, *, session=None, timeout=30.0):
        from vulnhound.contracts.engine import BaselineResponse
        self.sends += 1
        return BaselineResponse(
            status=200, elapsed_ms=1.0, body_digest="0" * 16, body_snippet="")

    async def record_approval(self, decision, req):
        return AuthorizationRecord(
            target_pattern=req.target + "*", allowed_check_ids="all",
            expires_at="2099-01-01T00:00:00", approved_by="api:stub")


class GatedExecutor:
    """recon 挂起直到放行；记录全部 phase 调用；可一次性在指定 phase 失败。"""

    def __init__(self, fail_phase: str | None = None):
        self.calls: list[str] = []
        self.entered_recon = asyncio.Event()
        self.release = asyncio.Event()
        self._fail_phase = fail_phase
        self._armed = fail_phase is not None

    async def execute(self, task: PhaseTask) -> None:
        if task.phase.value == "recon":
            self.entered_recon.set()
            await self.release.wait()
        self.calls.append(task.phase.value)
        if self._armed and task.phase.value == self._fail_phase:
            self._armed = False
            raise RuntimeError(f"boom at {task.phase.value}")


@pytest.fixture
async def make_env(tmp_path):
    """工厂：按用例注入 guard/executor，全部走公有构造面。"""
    made: list[tuple[TargetScheduler, SqliteStore]] = []

    async def _make(*, guard: GuardStub | None = None,
                    executor=None) -> tuple[ScanRunner, TargetScheduler, SqliteStore]:
        store = SqliteStore(tmp_path / "t.db")
        await store.__aenter__()
        g = guard or GuardStub()
        scheduler = TargetScheduler(store, executor or ProbeExecutor(g))
        runner = ScanRunner(store, g, scheduler)
        made.append((scheduler, store))
        return runner, scheduler, store

    yield _make
    for scheduler, store in made:
        await scheduler.shutdown()
        await store.__aexit__(None, None, None)


async def _preauth(runner: ScanRunner) -> str:
    return (await runner.submit(StartScanRequest(targets=["http://t/"]))).id


async def test_pause_at_boundary_then_resume_from_checkpoint(make_env):
    ex = GatedExecutor()
    runner, scheduler, store = await make_env(executor=ex)
    scan_id = await _preauth(runner)
    await ex.entered_recon.wait()

    pause_task = asyncio.create_task(runner.pause(scan_id))
    await asyncio.sleep(0)  # 让 pause 置位协作标志
    ex.release.set()
    paused = await asyncio.wait_for(pause_task, timeout=2)

    assert paused.state.value == "paused"
    assert paused.phase.value == "crawl"  # 断点 = 下一未完成 phase
    assert ex.calls == ["recon"]  # recon 已完成；crawl 未开始

    await runner.resume(scan_id)
    await scheduler.wait(scan_id)
    final = await store.get_scan(scan_id)
    assert final.state.value == "completed"
    assert ex.calls[1] == "crawl"  # 从断点续跑，不重跑 recon


async def test_cancel_running_skips_remaining_phases(make_env):
    ex = GatedExecutor()
    runner, scheduler, store = await make_env(executor=ex)
    scan_id = await _preauth(runner)
    await ex.entered_recon.wait()

    cancel_task = asyncio.create_task(runner.cancel(scan_id))
    await asyncio.sleep(0)
    ex.release.set()
    cancelled = await asyncio.wait_for(cancel_task, timeout=2)

    assert cancelled.state.value == "cancelled"
    assert ex.calls == ["recon"]  # 边界取消：在跑 phase 完成，剩余 phase 跳过


async def test_cancel_paused_is_direct(make_env):
    """paused（非调度中）取消：直接迁移，不经协作边界。"""
    ex = GatedExecutor()
    runner, scheduler, _ = await make_env(executor=ex)
    scan_id = await _preauth(runner)
    await ex.entered_recon.wait()
    pause_task = asyncio.create_task(runner.pause(scan_id))
    await asyncio.sleep(0)
    ex.release.set()
    await asyncio.wait_for(pause_task, timeout=2)
    assert ex.calls == ["recon"]  # 暂停于 crawl 断点

    cancelled = await runner.cancel(scan_id)
    assert cancelled.state.value == "cancelled"
    assert ex.calls == ["recon"]  # 非调度中的 paused：直接迁移，零执行


async def test_retry_failed_resumes_and_completes(make_env):
    ex = GatedExecutor(fail_phase="detect")
    runner, scheduler, store = await make_env(executor=ex)
    scan_id = await _preauth(runner)
    await ex.entered_recon.wait()
    ex.release.set()
    await scheduler.wait(scan_id)
    assert (await store.get_scan(scan_id)).state.value == "failed"

    row = await runner.retry(scan_id)
    assert row.state.value == "running"
    await scheduler.wait(scan_id)
    final = await store.get_scan(scan_id)
    assert final.state.value == "completed"
    assert "detect" in ex.calls  # 从断点重跑包含失败 phase


async def test_retest_reruns_full_pipeline_and_completes(make_env):
    ex = GatedExecutor()
    runner, scheduler, store = await make_env(executor=ex)
    scan_id = await _preauth(runner)
    await ex.entered_recon.wait()
    ex.release.set()
    await scheduler.wait(scan_id)
    first_run = len(ex.calls)

    row = await runner.retest(scan_id)
    assert row.state.value == "retesting"
    await ex.entered_recon.wait()  # 复测从 recon 重跑
    ex.release.set()
    await scheduler.wait(scan_id)

    final = await store.get_scan(scan_id)
    assert final.state.value == "completed"
    assert len(ex.calls) == first_run * 2  # 全 pipeline 重跑一遍
    tv = await store.get_trace_timeline(scan_id)
    states = [e.to_state.value for e in tv.events]
    assert "retesting" in states and states[-1] == "completed"


async def test_pause_illegal_when_completed(make_env):
    runner, scheduler, _ = await make_env()
    scan_id = await _preauth(runner)
    await scheduler.wait(scan_id)
    with pytest.raises(IllegalTransition):
        await runner.pause(scan_id)


async def test_cancel_illegal_when_completed(make_env):
    runner, scheduler, _ = await make_env()
    scan_id = await _preauth(runner)
    await scheduler.wait(scan_id)
    with pytest.raises(IllegalTransition):
        await runner.cancel(scan_id)


async def test_approve_runs_in_background(make_env):
    """审批路径改后台调度：approve 返回 authorized，跑完轮询到 completed（M0 语义回归）。"""
    runner, scheduler, store = await make_env(guard=GuardStub(deny=True))
    row = await runner.submit(StartScanRequest(targets=["http://t/"]))
    assert row.state.value == "awaiting_approval"

    final = await runner.approve(row.id, ApprovalDecision(
        approved=True, approved_check_ids=["sensitive-files"], ttl_days=30))
    assert final.state.value == "authorized"  # 后台模型：approve 只到 authorized
    await scheduler.wait(row.id)
    assert (await store.get_scan(row.id)).state.value == "completed"
