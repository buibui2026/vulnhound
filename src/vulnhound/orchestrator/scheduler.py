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
from vulnhound.contracts.state import (
    ScanEvent,
    ScanPhase,
    ScanState,
    next_phase,
    next_state,
)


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


class _Control:
    """单 scan 协作控制：pause/cancel 请求标志 + 生效回执事件。"""

    def __init__(self) -> None:
        self.pause_requested = False
        self.cancel_requested = False
        self.paused = asyncio.Event()
        self.cancelled = asyncio.Event()


class TargetScheduler:
    """队列 + semaphore 并发调度；SCHEDULE 在取到槽位后发生（running=真在跑）。"""

    def __init__(self, store: Store, executor: PhaseExecutor, max_concurrency: int = 3):
        self._store = store
        self._executor = executor
        self._sem = asyncio.Semaphore(max_concurrency)
        self._tasks: dict[str, asyncio.Task[None]] = {}
        self._controls: dict[str, _Control] = {}

    # —— 提交 ——

    def submit(self, scan_id: str, *, retest: bool = False) -> None:
        """入队（authorized / resume 后 running / retesting 状态的 scan）。"""
        running = self._tasks.get(scan_id)
        if running is not None and not running.done():
            return  # 幂等：已在队列/执行中
        ctrl = _Control()
        self._controls[scan_id] = ctrl
        task = asyncio.create_task(self._run(scan_id, retest))
        self._tasks[scan_id] = task

        def _cleanup(_: object) -> None:
            self._tasks.pop(scan_id, None)
            self._controls.pop(scan_id, None)

        task.add_done_callback(_cleanup)

    # —— 协作控制（在 phase 边界生效）——

    async def request_pause(self, scan_id: str) -> ScanRow:
        """请求暂停：标志即时置位，当前 phase 跑完的边界生效（断点=下一未完成
        phase）。非法状态（如 retesting/completed）抛 IllegalTransition。"""
        return await self._request_control(
            scan_id, ScanEvent.PAUSE, "pause_requested", "paused")

    async def request_cancel(self, scan_id: str) -> ScanRow:
        """请求取消：标志即时置位，当前 phase 跑完的边界生效，剩余 phase 跳过。"""
        return await self._request_control(
            scan_id, ScanEvent.CANCEL, "cancel_requested", "cancelled")

    async def _request_control(self, scan_id: str, event: ScanEvent,
                               flag: str, done: str) -> ScanRow:
        ctrl, task = self._controls.get(scan_id), self._tasks.get(scan_id)
        active = ctrl is not None and task is not None and not task.done()
        if active:
            setattr(ctrl, flag, True)  # 先置位再校验：首个事件循环节拍内可见；
            # 校验失败时标志是哑操作（retest 不兑现、终态任务不再读标志）
        row = await self._store.get_scan(scan_id)
        next_state(row.state, event)  # 合法性由契约迁移表裁决（如 retesting→409）
        if active:
            assert ctrl is not None and task is not None
            await self._await_control(getattr(ctrl, done), task)
            return await self._store.get_scan(scan_id)
        return await self._store.transition_scan(scan_id, event, trigger="api")

    async def _await_control(self, event: asyncio.Event,
                             task: asyncio.Task[None]) -> None:
        """等控制生效；scan 先到终态（完成/失败竞态）或超时则返回当前实际状态
        （标志保持置位，长 phase 结束后的下一边界仍会兑现）。"""
        await asyncio.wait(
            {asyncio.ensure_future(event.wait()), asyncio.ensure_future(
                asyncio.shield(task))},
            timeout=10.0, return_when=asyncio.FIRST_COMPLETED)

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
        """进程重启恢复：遗留 running 的 scan 置 paused（人工 resume 回断点）；
        authorized（排队中进程死亡）与 retesting 孤儿重新入队续跑。"""
        paused: list[str] = []
        for row in await self._store.list_scans(states=[ScanState.RUNNING]):
            await self._store.transition_scan(
                row.id, ScanEvent.PAUSE, trigger="scheduler", reason="进程重启恢复")
            paused.append(row.id)
        for row in await self._store.list_scans(states=[ScanState.AUTHORIZED]):
            self.submit(row.id)  # 内存队列已丢，据库态重建
        for row in await self._store.list_scans(states=[ScanState.RETESTING]):
            self.submit(row.id, retest=True)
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
            ctrl = self._controls.get(scan_id)
            # retest 期间不兑现 pause/cancel（迁移表不允许，等待方在完成时唤醒）
            if not retest and ctrl is not None and ctrl.cancel_requested:
                await self._store.transition_scan(
                    scan_id, ScanEvent.CANCEL, trigger="scheduler")
                ctrl.cancelled.set()
                return
            try:
                await self._executor.execute(
                    PhaseTask(scan_id=scan_id, target=row.target_id, phase=phase))
            except asyncio.CancelledError:
                raise  # 关停不判失败，留给 recover
            except Exception as e:  # noqa: BLE001 — 任意执行器异常=故障隔离契约本体
                await self._fail_quietly(scan_id, f"{type(e).__name__}: {e}")
                return
            nxt = next_phase(phase)
            if nxt is None:
                await self._store.transition_scan(
                    scan_id,
                    ScanEvent.RETEST_DONE if retest else ScanEvent.COMPLETE,
                    trigger="scheduler")
                return
            if not retest and ctrl is not None and ctrl.pause_requested:
                await self._store.transition_scan(
                    scan_id, ScanEvent.PAUSE, trigger="scheduler",
                    reason="人工暂停", phase=nxt)
                ctrl.paused.set()
                return
            row = await self._store.transition_scan(
                scan_id, ScanEvent.PHASE_DONE, trigger="scheduler",
                reason=f"{phase.value} done", phase=nxt)
            if (row.agent_gate and nxt is ScanPhase.TRIAGE and not retest):
                # 引擎扫描完成：门控模式下停在 Agent 阶段前，等人工发起 LLM 测试
                await self._store.transition_scan(
                    scan_id, ScanEvent.PAUSE, trigger="scheduler",
                    reason="引擎扫描完成：待人工发起 LLM 测试", phase=nxt)
                ctrl = self._controls.get(scan_id)
                if ctrl is not None:
                    ctrl.paused.set()
                return
            phase = row.phase

    async def _fail_quietly(self, scan_id: str, error_ctx: str) -> None:
        """FAIL 迁移；若状态已被并发操作改走（如 cancel 竞态）则不覆盖。"""
        try:
            await self._store.fail_scan(scan_id, error_ctx)
        except VulnhoundError:
            pass
