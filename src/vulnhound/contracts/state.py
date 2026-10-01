"""Scan 状态机：纯函数迁移表，全系统唯一的状态决策点。

不变量 B：状态迁移只由 Orchestrator 经 ``next_state()`` 判定，
事务内落 ``scan_events``。单测迁移矩阵即覆盖全部状态逻辑。
"""

from enum import Enum

from vulnhound.contracts.errors import IllegalTransition


class ScanState(str, Enum):
    """扫描顶级状态（少而硬：加环节只加 phase，不改状态机）。"""

    CREATED = "created"
    AWAITING_APPROVAL = "awaiting_approval"
    REJECTED = "rejected"
    AUTHORIZED = "authorized"
    RUNNING = "running"
    PAUSED = "paused"
    FAILED = "failed"
    CANCELLED = "cancelled"
    COMPLETED = "completed"
    RETESTING = "retesting"


class ScanPhase(str, Enum):
    """running 内的执行阶段，顺序推进（断点恢复的粒度）。"""

    RECON = "recon"
    CRAWL = "crawl"
    ANALYZE = "analyze"
    DETECT = "detect"
    VERIFY = "verify"
    TRIAGE = "triage"
    REPORT = "report"


class ScanEvent(str, Enum):
    """触发状态迁移的事件（authorize = 清单内目标直通，免人工审批）。"""

    SUBMIT = "submit"
    AUTHORIZE = "authorize"
    APPROVE = "approve"
    REJECT = "reject"
    SCHEDULE = "schedule"
    PHASE_DONE = "phase_done"
    COMPLETE = "complete"
    FAIL = "fail"
    RETRY = "retry"
    PAUSE = "pause"
    RESUME = "resume"
    CANCEL = "cancel"
    RETEST = "retest"
    RETEST_DONE = "retest_done"


_TRANSITIONS: dict[tuple[ScanState, ScanEvent], ScanState] = {
    (ScanState.CREATED, ScanEvent.SUBMIT): ScanState.AWAITING_APPROVAL,
    (ScanState.CREATED, ScanEvent.AUTHORIZE): ScanState.AUTHORIZED,  # 清单内直通
    (ScanState.AWAITING_APPROVAL, ScanEvent.APPROVE): ScanState.AUTHORIZED,
    (ScanState.AWAITING_APPROVAL, ScanEvent.REJECT): ScanState.REJECTED,
    (ScanState.AUTHORIZED, ScanEvent.SCHEDULE): ScanState.RUNNING,
    (ScanState.RUNNING, ScanEvent.PHASE_DONE): ScanState.RUNNING,  # phase 推进，状态不变
    (ScanState.RETESTING, ScanEvent.PHASE_DONE): ScanState.RETESTING,  # 复测逐 phase 推进
    (ScanState.RETESTING, ScanEvent.FAIL): ScanState.FAILED,  # 复测失败可走 failed→retry 回路
    (ScanState.RUNNING, ScanEvent.COMPLETE): ScanState.COMPLETED,
    (ScanState.RUNNING, ScanEvent.FAIL): ScanState.FAILED,
    (ScanState.RUNNING, ScanEvent.PAUSE): ScanState.PAUSED,
    (ScanState.RUNNING, ScanEvent.CANCEL): ScanState.CANCELLED,
    (ScanState.PAUSED, ScanEvent.RESUME): ScanState.RUNNING,
    (ScanState.PAUSED, ScanEvent.CANCEL): ScanState.CANCELLED,
    (ScanState.FAILED, ScanEvent.RETRY): ScanState.RUNNING,
    (ScanState.FAILED, ScanEvent.CANCEL): ScanState.CANCELLED,
    (ScanState.COMPLETED, ScanEvent.RETEST): ScanState.RETESTING,
    (ScanState.RETESTING, ScanEvent.RETEST_DONE): ScanState.COMPLETED,
}

_PHASES = list(ScanPhase)


def next_state(current: ScanState, event: ScanEvent) -> ScanState:
    """纯函数迁移表；非法组合抛 ``IllegalTransition(current, event)``。"""
    try:
        return _TRANSITIONS[(current, event)]
    except KeyError:
        raise IllegalTransition(current.value, event.value) from None


def next_phase(current: ScanPhase) -> ScanPhase | None:
    """返回下一个 phase；report 之后返回 None（最后一个 phase）。"""
    i = _PHASES.index(current)
    return _PHASES[i + 1] if i + 1 < len(_PHASES) else None
