"""TargetScheduler 契约测试：phase 推进 / 断点重试 / 故障隔离 / 并发上限 / 重启恢复。

接缝 = TargetScheduler 公有方法 + Store 落库行为（状态与事件序列）。
"""

import asyncio

import pytest

from vulnhound.contracts.state import ScanEvent, ScanPhase, ScanState
from vulnhound.orchestrator.scheduler import PhaseTask, TargetScheduler
from vulnhound.store.store import SqliteStore


@pytest.fixture
async def store(tmp_path):
    s = SqliteStore(tmp_path / "t.db")
    await s.__aenter__()
    yield s
    await s.__aexit__(None, None, None)


class ScriptedExecutor:
    """记录 (target, phase) 调用序列；指定 target×phase 抛异常模拟故障。"""

    def __init__(self, fail_target: str | None = None,
                 fail_phase: ScanPhase | None = None):
        self.calls: list[tuple[str, str]] = []
        self._fail_target = fail_target
        self._fail_phase = fail_phase
        self._armed = fail_target is not None  # 一次性故障：重试即恢复

    async def execute(self, task: PhaseTask) -> None:
        self.calls.append((task.target, task.phase.value))
        if self._armed and task.target == self._fail_target \
                and task.phase is self._fail_phase:
            self._armed = False
            raise RuntimeError(f"boom {task.target}")


async def _authorized(store: SqliteStore, target: str) -> str:
    row = await store.create_scan(target, [])
    await store.transition_scan(row.id, ScanEvent.AUTHORIZE, trigger="test")
    return row.id


async def test_submit_drives_all_phases_to_completed(store):
    ex = ScriptedExecutor()
    sched = TargetScheduler(store, ex)
    scan_id = await _authorized(store, "http://t/")

    sched.submit(scan_id)
    await sched.wait(scan_id)

    final = await store.get_scan(scan_id)
    assert final.state is ScanState.COMPLETED
    assert final.phase is ScanPhase.REPORT  # 完成后停在最后一个 phase
    assert [p for _, p in ex.calls] == [p.value for p in ScanPhase]

    tv = await store.get_trace_timeline(scan_id)
    seq = [(e.from_state.value, e.to_state.value) for e in tv.events]
    assert seq == [("created", "authorized"), ("authorized", "running")] \
        + [("running", "running")] * 6 + [("running", "completed")]


async def test_failure_isolated_and_retry_resumes_from_checkpoint(store):
    ex = ScriptedExecutor(fail_target="http://bad/", fail_phase=ScanPhase.DETECT)
    sched = TargetScheduler(store, ex)
    ok_a = await _authorized(store, "http://a/")
    bad = await _authorized(store, "http://bad/")
    ok_c = await _authorized(store, "http://c/")

    for sid in (ok_a, bad, ok_c):
        sched.submit(sid)
    await sched.wait_all()

    assert (await store.get_scan(ok_a)).state is ScanState.COMPLETED  # 故障隔离
    assert (await store.get_scan(ok_c)).state is ScanState.COMPLETED
    failed = await store.get_scan(bad)
    assert failed.state is ScanState.FAILED
    assert failed.phase is ScanPhase.DETECT  # 断点 = 失败 phase
    assert failed.error_ctx and "RuntimeError" in failed.error_ctx

    checkpoint = len(ex.calls)
    await store.transition_scan(bad, ScanEvent.RETRY, trigger="test")
    sched.submit(bad)
    await sched.wait(bad)
    assert (await store.get_scan(bad)).state is ScanState.COMPLETED
    resumed = [p for _, p in ex.calls[checkpoint:]]
    assert resumed[0] == "detect"  # 从断点恢复，不重跑 recon/crawl/analyze
    assert resumed == ["detect", "verify", "triage", "report"]


class GateExecutor:
    """进入 phase 即挂起，配合事件观测并发上限。"""

    def __init__(self, notify_at: int):
        self._notify_at = notify_at
        self.active = 0
        self.max_active = 0
        self.reached = asyncio.Event()
        self.release = asyncio.Event()

    async def execute(self, task: PhaseTask) -> None:
        self.active += 1
        self.max_active = max(self.max_active, self.active)
        if self.active >= self._notify_at:
            self.reached.set()
        await self.release.wait()
        self.active -= 1


async def test_concurrency_cap_enforced(store):
    ex = GateExecutor(notify_at=3)
    sched = TargetScheduler(store, ex, max_concurrency=3)
    ids = [await _authorized(store, f"http://t{i}/") for i in range(3)]
    for sid in ids:
        sched.submit(sid)

    await asyncio.wait_for(ex.reached.wait(), timeout=2)
    assert ex.active == 3  # 3 目标互不阻塞
    ex.release.set()
    await sched.wait_all()
    for sid in ids:
        assert (await store.get_scan(sid)).state is ScanState.COMPLETED


async def test_concurrency_one_runs_sequentially(store):
    ex = GateExecutor(notify_at=1)
    sched = TargetScheduler(store, ex, max_concurrency=1)
    ids = [await _authorized(store, f"http://t{i}/") for i in range(3)]
    for sid in ids:
        sched.submit(sid)

    await asyncio.wait_for(ex.reached.wait(), timeout=2)
    assert ex.active == 1  # semaphore=1：其他目标被挡在槽外
    ex.release.set()
    await sched.wait_all()
    assert ex.max_active == 1


async def test_recover_pauses_stale_running_scans(store):
    ex = ScriptedExecutor()
    sched = TargetScheduler(store, ex)
    stale1 = await _authorized(store, "http://a/")
    stale2 = await _authorized(store, "http://b/")
    # 模拟进程崩溃：直接置 running（无调度器在跑）
    for sid in (stale1, stale2):
        await store.transition_scan(sid, ScanEvent.SCHEDULE, trigger="crash",
                                    phase=ScanPhase.RECON)

    paused = await sched.recover()

    assert sorted(paused) == sorted([stale1, stale2])
    for sid in (stale1, stale2):
        row = await store.get_scan(sid)
        assert row.state is ScanState.PAUSED
        assert row.phase is ScanPhase.RECON  # 断点保留
    assert await sched.recover() == []  # 无运行中则空
