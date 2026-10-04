"""D 线收尾回归：多目标扇出 / 恢复全覆盖 / retest 期 409 / phase 序列解耦。"""

import asyncio

import pytest

from vulnhound.contracts.authz import GuardDecision
from vulnhound.contracts.errors import IllegalTransition
from vulnhound.contracts.service_io import StartScanRequest
from vulnhound.contracts.state import ScanEvent, ScanPhase, ScanState
from vulnhound.orchestrator import scheduler as sched_mod
from vulnhound.orchestrator.runner import ScanRunner
from vulnhound.orchestrator.scheduler import PhaseTask, TargetScheduler
from vulnhound.store.store import SqliteStore


class AllowGuard:
    """清单全中：start_scan 走 AUTHORIZE 直通。"""

    async def check(self, req, *, ci=None):
        return GuardDecision(allowed=True)

    async def send(self, req, *, session=None, timeout=30.0):
        from vulnhound.contracts.engine import BaselineResponse
        return BaselineResponse(
            status=200, elapsed_ms=1.0, body_digest="0" * 16, body_snippet="")

    async def record_approval(self, decision, req):
        from vulnhound.contracts.authz import AuthorizationRecord
        return AuthorizationRecord(
            target_pattern=req.target + "*", allowed_check_ids="all",
            expires_at="2099-01-01T00:00:00", approved_by="api:stub")


class NoopExecutor:
    """全 phase 空跑（不发不收）。"""

    async def execute(self, task: PhaseTask) -> None:
        return None


@pytest.fixture
async def make(tmp_path):
    made: list[tuple[TargetScheduler, SqliteStore]] = []

    async def _make(*, guard=None, executor=None) -> tuple[
            ScanRunner, TargetScheduler, SqliteStore]:
        store = SqliteStore(tmp_path / "t.db")
        await store.__aenter__()
        g = guard or AllowGuard()
        sched = TargetScheduler(store, executor or NoopExecutor())
        made.append((sched, store))
        return ScanRunner(store, g, sched), sched, store

    yield _make
    for sched, store in made:
        await sched.shutdown()
        await store.__aexit__(None, None, None)


async def test_submit_fans_out_all_targets(make):
    """多目标：每个 target 一个 scan，全部调度执行，无静默丢弃。"""
    runner, sched, store = await make()
    first = await runner.submit(StartScanRequest(
        targets=["http://a/", "http://b/", "http://c/"]))
    await sched.wait_all()

    rows = await store.list_scans()
    assert len(rows) == 3  # 三个目标三个 scan（GET /scans 即多目标总览）
    assert {r.target_id for r in rows} == {"http://a/", "http://b/", "http://c/"}
    assert first.target_id == "http://a/"  # 返回首个为代表（响应契约单 scan_id）
    assert all(r.state is ScanState.COMPLETED for r in rows)


async def test_recover_reenqueues_authorized_and_pauses_running(make):
    """进程重启恢复全覆盖：running→paused；authorized 孤儿重新入队。"""
    _, sched, store = await make()
    # 孤儿 authorized：进程死时还排着队（内存队列丢失）
    a = await store.create_scan("http://a/", [])
    await store.transition_scan(a.id, ScanEvent.AUTHORIZE, trigger="test")
    # 孤儿 running：中断在 detect
    b = await store.create_scan("http://b/", [])
    await store.transition_scan(b.id, ScanEvent.AUTHORIZE, trigger="test")
    await store.transition_scan(b.id, ScanEvent.SCHEDULE, trigger="test",
                                phase=ScanPhase.DETECT)

    paused = await sched.recover()

    assert paused == [b.id]  # running → paused（断点 detect 保留）
    await sched.wait_all()
    assert (await store.get_scan(b.id)).state is ScanState.PAUSED
    assert (await store.get_scan(a.id)).state is ScanState.COMPLETED  # 重新入队跑完


class ReconGated:
    """recon 挂起直到放行；记录调用。"""

    def __init__(self):
        self.calls: list[str] = []
        self.entered = asyncio.Event()
        self.release = asyncio.Event()

    async def execute(self, task: PhaseTask) -> None:
        if task.phase is ScanPhase.RECON:
            self.entered.set()
            await self.release.wait()
        self.calls.append(task.phase.value)


async def test_pause_cancel_during_retest_raise_illegal(make):
    """retesting 状态无 pause/cancel 迁移：须抛 IllegalTransition（409），不是 200。"""
    ex = ReconGated()
    runner, sched, store = await make(executor=ex)
    scan_id = (await runner.submit(StartScanRequest(targets=["http://t/"]))).id
    await ex.entered.wait()
    ex.release.set()
    await sched.wait(scan_id)  # completed

    await runner.retest(scan_id)
    await ex.entered.wait()  # retest 的 recon 挂起中 → 状态 retesting
    assert (await store.get_scan(scan_id)).state is ScanState.RETESTING

    with pytest.raises(IllegalTransition):
        await runner.pause(scan_id)
    with pytest.raises(IllegalTransition):
        await runner.cancel(scan_id)

    ex.release.set()  # 收尾，不留挂起任务
    await sched.wait(scan_id)


async def test_phase_sequence_is_table_driven(make, monkeypatch):
    """解耦回归：phase 序列来自 next_phase 表——调度器不硬编码 phase 链。
    换一个假序列（跳过/重复 phase），调度器代码零改动照常推进到完成。"""
    calls: list[str] = []
    fake_seq = ["recon", "detect", "detect", "report"]  # 假 phase 流：跳过+重复
    following = iter(fake_seq[1:])  # next_phase 按推进顺序消费（含重复）

    def fake_next_phase(current: ScanPhase) -> ScanPhase | None:
        nxt = next(following, None)
        return ScanPhase(nxt) if nxt is not None else None

    monkeypatch.setattr(sched_mod, "next_phase", fake_next_phase)

    class Recorder:
        async def execute(self, task: PhaseTask) -> None:
            calls.append(task.phase.value)

    runner, sched, store = await make(executor=Recorder())
    scan_id = (await runner.submit(StartScanRequest(targets=["http://t/"]))).id
    await sched.wait(scan_id)

    assert calls == fake_seq  # 完全按表推进（含重复 detect）
    assert (await store.get_scan(scan_id)).state is ScanState.COMPLETED


async def test_retest_filter_scoped_to_context(tmp_path):
    """定向复测过滤：set_retest_filter 落到 scan 级 ScanContext；空参=全量（None）。"""
    from vulnhound.orchestrator.pipeline import ScanPipelineExecutor
    from vulnhound.vulndb.registry import CheckRegistry

    store = SqliteStore(tmp_path / "f.db")
    await store.__aenter__()
    try:
        executor = ScanPipelineExecutor(AllowGuard(), store, CheckRegistry.load())
        executor.set_retest_filter("s1", ["e1", "e2"], ["sqli-error"])
        ctx = executor._contexts["s1"]
        assert ctx.retest_entries == {"e1", "e2"}
        assert ctx.retest_checks == {"sqli-error"}

        executor.set_retest_filter("s1", None, None)  # 全量复测
        assert ctx.retest_entries is None and ctx.retest_checks is None
    finally:
        await store.__aexit__(None, None, None)
