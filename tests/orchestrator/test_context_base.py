"""ScanContext 与 PhaseHandler 协议：共享状态按 scan 隔离 + 结构化匹配。"""
from vulnhound.contracts.engine import Param
from vulnhound.contracts.state import ScanPhase
from vulnhound.orchestrator.phases.base import applies
from vulnhound.orchestrator.scan_context import ScanContext


def _ctx(scan_id="s1"):
    return ScanContext(scan_id=scan_id, target="http://t/",
                       store=None, keeper=None, registry=None)


def test_context_caches_are_per_scan_isolated():
    a, b = _ctx("s1"), _ctx("s2")
    a.sessions["s1"] = object()
    assert "s1" not in b.sessions and b.sessions == {}


def test_handler_protocol_structural():
    class _H:  # 纯结构实现即匹配
        phase = ScanPhase.DETECT

        async def handle(self, ctx, task): ...

    from vulnhound.orchestrator.phases.base import PhaseHandler
    assert isinstance(_H(), PhaseHandler)


def test_applies_param_kinds():
    from vulnhound.contracts.engine import Entry
    e = Entry(id="e1", url="http://t/?id=1", method="GET", entry_type="url",
              params=[Param(name="id", location="query")])
    assert applies(["url"], e) and applies(["query_param"], e) and not applies(["form"], e)
