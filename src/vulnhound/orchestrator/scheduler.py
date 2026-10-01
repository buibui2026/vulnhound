"""TargetScheduler：多目标并发调度与 phase 推进（docs/modules/03）。

只发 phase 指令（PhaseExecutor 接缝），自己不跑检测、不出站。
并发 = asyncio.Semaphore（默认 3，可配），单目标失败只置失败自身（故障隔离）；
断点恢复 = scan.phase（PHASE_DONE 落下一未完成 phase，RETRY/RESUME 从断点续跑）。
"""

import asyncio
from dataclasses import dataclass
from typing import Protocol

from vulnhound.contracts.errors import VulnhoundError
from vulnhound.contracts.protocols import Store
from vulnhound.contracts.rows import ScanRow
from vulnhound.contracts.state import ScanEvent, ScanPhase, ScanState, next_phase


@dataclass(frozen=True)
class PhaseTask:
    """phase 指令：engine/agents 适配器（A/B 线）收到的全部上下文。"""

    scan_id: str
    target: str
    phase: ScanPhase


class PhaseExecutor(Protocol):
    """phase 执行接缝。A 线 engine / B 线 agents 适配器在此挂入；
    抛异常 = 本 phase 失败，调度器将 scan 置 failed 并保留 phase 断点。"""

    async def execute(self, task: PhaseTask) -> None: ...


class TargetScheduler:
    """队列 + semaphore 并发调度；SCHEDULE 在取到槽位后发生（running=真在跑）。"""

    def __init__(self, store: Store, executor: PhaseExecutor, max_concurrency: int = 3):
        self._store = store
        self._executor = executor
        self._sem = asyncio.Semaphore(max_concurrency)
        self._tasks: dict[str, asyncio.Task[None]] = {}

    # —— 提交 ——

    def submit(self, scan_id: str, *, retest: bool = False) -> None:
        """入队（authorized / resume 后 running / retesting 状态的 scan）。"""
        running = self._tasks.get(scan_id)
        if running is not None and not running.done():
            return  # 幂等：已在队列/执行中
        task = asyncio.create_task(self._run(scan_id, retest))
        self._tasks[scan_id] = task
        task.add_done_callback(lambda _: self._tasks.pop(scan_id, None))

    # —— 生命周期 ——

    async def wait(self, scan_id: str) -> None:
        """等单个 scan 的当前调度轮结束（终态或 paused）。"""
        task = self._tasks.get(scan_id)
        if task is not None:
            await asyncio.gather(task, return_exceptions=True)

    async def wait_all(self) -> None:
        await asyncio.gather(*list(self._tasks.values()), return_exceptions=True)

    async def shutdown(self) -> None:
        """取消所有在跑 scan（留给下次启动 recover 置 paused）。"""
        tasks = list(self._tasks.values())
        for t in tasks:
            t.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)

    async def recover(self) -> list[str]:
        """进程重启恢复：遗留 running 的 scan 置 paused（人工 resume 回断点）。"""
        paused: list[str] = []
        for row in await self._store.list_scans(states=[ScanState.RUNNING]):
            await self._store.transition_scan(
                row.id, ScanEvent.PAUSE, trigger="scheduler", reason="进程重启恢复")
            paused.append(row.id)
        return paused

    # —— 执行 ——

    async def _run(self, scan_id: str, retest: bool) -> None:
        async with self._sem:
            await self._drive(scan_id, retest)

    async def _drive(self, scan_id: str, retest: bool) -> None:
        row = await self._store.get_scan(scan_id)
        if row.state is ScanState.AUTHORIZED:
            row = await self._store.transition_scan(
                scan_id, ScanEvent.SCHEDULE, trigger="scheduler",
                phase=ScanPhase.RECON)
        phase = row.phase or ScanPhase.RECON
        while phase is not None:
            try:
                await self._executor.execute(
                    PhaseTask(scan_id=scan_id, target=row.target_id, phase=phase))
            except asyncio.CancelledError:
                raise  # 关停不判失败，留给 recover
            except Exception as e:
                await self._fail_quietly(scan_id, f"{type(e).__name__}: {e}")
                return
            nxt = next_phase(phase)
            if nxt is None:
                await self._store.transition_scan(
                    scan_id,
                    ScanEvent.RETEST_DONE if retest else ScanEvent.COMPLETE,
                    trigger="scheduler")
                return
            row = await self._store.transition_scan(
                scan_id, ScanEvent.PHASE_DONE, trigger="scheduler",
                reason=f"{phase.value} done", phase=nxt)
            phase = row.phase

    async def _fail_quietly(self, scan_id: str, error_ctx: str) -> None:
        """FAIL 迁移；若状态已被并发操作改走（如 cancel 竞态）则不覆盖。"""
        try:
            await self._store.fail_scan(scan_id, error_ctx)
        except VulnhoundError:
            pass
