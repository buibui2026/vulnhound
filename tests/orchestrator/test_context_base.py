"""ScanContext 与 PhaseHandler 协议：共享状态按 scan 隔离 + 结构化匹配。

注意：test_sitemap_digest_matches_pipeline_* 是双轨窗口（Task 2-6 搬移期间
pipeline._sitemap_digest 仍存活）的等价性钉子——Task 5/6 删除旧函数时一并删除本测试。
"""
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


def test_sitemap_digest_matches_pipeline_during_dual_track():
    """钉死：phases.base.sitemap_digest 与 pipeline._sitemap_digest 字节等价，
    防止双轨窗口（T2-T6）搬移期间静默漂移违反行为等价铁律。
    Task 5/6 删除旧函数时一并删除本测试（连同文件头注释）。"""
    from vulnhound.contracts.engine import Entry, SiteMap
    from vulnhound.orchestrator import pipeline
    from vulnhound.orchestrator.phases.base import sitemap_digest

    entries = [
        (Entry(id=f"s1:e{i}", url=f"http://t/p{i}", method="GET",
               entry_type="url",
               params=[Param(name="id", location="query", value=str(i)),
                       Param(name="csrf", location="form")])
         if i % 3 == 0 else
         Entry(id=f"s1:e{i}", url=f"http://t/p{i}", method="GET",
               entry_type="url"))
        for i in range(85)  # >80：覆盖"另有 N 条未列出"截断尾行
    ]
    sm = SiteMap(target_id="t", entries=entries, stats={"pages_crawled": 85})
    assert sitemap_digest(sm) == pipeline._sitemap_digest(sm)
