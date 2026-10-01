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
    (ScanState.RETESTING, ScanEvent.PHASE_DONE, ScanState.RETESTING),   # 复测同样逐 phase 推进
    (ScanState.RETESTING, ScanEvent.FAIL, ScanState.FAILED),            # 复测失败可 retry（failed→running）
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
