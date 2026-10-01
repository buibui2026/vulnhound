"""目录发现制注册表：收集三系注册文件，重复 phase 拒绝。"""
import types

import pytest

from vulnhound.contracts.errors import PluginError
from vulnhound.contracts.state import ScanPhase


def test_engine_registration_declares_phases():
    from vulnhound.orchestrator.phases.registry import engine_registration as er
    assert {ScanPhase.CRAWL, ScanPhase.DETECT, ScanPhase.VERIFY} <= set(er.PHASES)


def test_agents_registration_declares_phases():
    from vulnhound.orchestrator.phases.registry import agents_registration as ar
    assert {ScanPhase.ANALYZE, ScanPhase.TRIAGE, ScanPhase.REPORT} <= set(ar.PHASES)


def test_discovery_collects_all_without_duplicates():
    from vulnhound.orchestrator.phases.registry import discover_specs
    specs = discover_specs()
    phases = [s.phase for s in specs]
    assert len(phases) == len(set(phases)), "phase 必须唯一"
    assert ScanPhase.RECON in phases


def test_discovery_keeps_dotted_paths():
    """spec 只携带 dotted 路径不解析（模块可能尚未存在，T6 才接通导入）。"""
    from vulnhound.orchestrator.phases.registry import discover_specs
    by_phase = {s.phase: s.dotted for s in discover_specs()}
    assert by_phase[ScanPhase.RECON] == (
        "vulnhound.orchestrator.phases.recon.ReconHandler")
    assert by_phase[ScanPhase.REPORT].endswith("ReportHandler")


def test_discover_recon_hooks_collects_session_registration():
    from vulnhound.orchestrator.phases.registry import discover_recon_hooks
    hooks = discover_recon_hooks()
    assert "vulnhound.orchestrator.phases.recon.login_hook" in hooks


def test_discover_rejects_duplicate_phase(monkeypatch):
    """两系注册文件撞 phase = 装配错误，启动即拒（不静默遮蔽）；
    报错带撞方注册模块名（定位到领地文件）。"""
    import vulnhound.orchestrator.phases.registry as reg

    fake = [
        types.SimpleNamespace(
            __name__="fake_engine", HANDLERS=[(ScanPhase.RECON, "x.A"),
                                              (ScanPhase.CRAWL, "x.B")]),
        types.SimpleNamespace(
            __name__="fake_agents", HANDLERS=[(ScanPhase.CRAWL, "x.C")]),
    ]
    monkeypatch.setattr(reg, "_load_registration_modules", lambda: fake)
    with pytest.raises(PluginError, match=r"CRAWL.*fake_agents"):
        reg.discover_specs()


def test_registration_phases_match_handlers_declared():
    """PHASES 声明与 HANDLERS 条目一致（注册文件是各系手工领地，钉住一致性）。"""
    from vulnhound.orchestrator.phases.registry import (
        agents_registration as ar,
    )
    from vulnhound.orchestrator.phases.registry import (
        engine_registration as er,
    )

    for mod in (er, ar):
        declared = {phase for phase, _ in mod.HANDLERS}
        assert declared == set(mod.PHASES), mod.__name__
