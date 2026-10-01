"""目录发现制注册表（共享追加面的零冲突形态）。

关键设计：每个特性系独占一个 ``*_registration.py``，声明 ``HANDLERS``
（(phase, dotted) 列表）与可选 ``RECON_HOOKS``；本 ``__init__`` 用
pkgutil 扫描目录收集。新特性接入 = 新增注册文件 + 新增 handler 文件，
零共享编辑——两个分支在同一文件末尾追加仍会冲突，目录级新增不会。
"""
import importlib
import pkgutil

from vulnhound.contracts.errors import PluginError
from vulnhound.contracts.state import ScanPhase


class HandlerSpec:
    """phase → handler 的注册声明。dotted 只收集不解析（Task 6 装配层接通）。"""

    def __init__(self, phase: ScanPhase, dotted: str):
        self.phase = phase
        self.dotted = dotted  # "vulnhound.orchestrator.phases.detect.DetectHandler"


def _load_registration_modules() -> list:
    mods = []
    for m in pkgutil.iter_modules(__path__):
        if m.name.endswith("_registration"):
            mods.append(importlib.import_module(f"{__name__}.{m.name}"))
    if not mods:
        raise PluginError("phases/registry/ 下无任何 *_registration.py")
    return mods


def discover_specs() -> list[HandlerSpec]:
    specs: list[HandlerSpec] = []
    seen: set[ScanPhase] = set()
    for mod in _load_registration_modules():
        for phase, dotted in getattr(mod, "HANDLERS", []):
            if phase in seen:
                raise PluginError(f"phase 重复注册: {phase}（{mod.__name__}）")
            seen.add(phase)
            specs.append(HandlerSpec(phase, dotted))
    return specs


def discover_recon_hooks() -> list[str]:
    out: list[str] = []
    for mod in _load_registration_modules():
        out.extend(getattr(mod, "RECON_HOOKS", []))
    return out
