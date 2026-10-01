"""检测项注册表：入口点解析 + detector/verifier 工厂绑定 + 目录供给。

vulndb 与 engine 互不静态 import（边界表"允许 import"列各只有 contracts）——
YAML 里的入口点字符串在运行时经 importlib 动态解析，数据驱动绑定不产生静态依赖。
相对路径（如 ``detectors.sqli.ErrorBasedDetector``）解析到 ``vulnhound.engine`` 下；
完整 dotted 路径（如 ``mypkg.checks.FooDetector``）直接解析（第三方扩展位）。
"""

from __future__ import annotations

import importlib
from collections.abc import Sequence
from pathlib import Path

from vulnhound.contracts.errors import PluginError
from vulnhound.contracts.protocols import Detector, Verifier
from vulnhound.contracts.vulndb import CheckDef
from vulnhound.vulndb.loader import load_checks

_ENGINE_ROOT = "vulnhound.engine"


def resolve_class(entry_point: str) -> type:
    """解析入口点字符串为类；两处都失败即 PluginError（启动 fail-fast）。"""
    module_name, _, cls_name = entry_point.rpartition(".")
    if not module_name:
        raise PluginError(f"入口点格式非法: {entry_point!r}（应为 module.Class）")
    attempts: list[str] = []
    for candidate in (f"{_ENGINE_ROOT}.{module_name}", module_name):
        try:
            return getattr(importlib.import_module(candidate), cls_name)
        except (ImportError, AttributeError) as e:
            attempts.append(f"{candidate}: {type(e).__name__} {e}")
    raise PluginError(f"入口点不可解析: {entry_point!r} → " + "；".join(attempts))


class CheckRegistry:
    """构造即全量校验（入口点可解析 + 实现 Detector/Verifier 协议），失败即拒绝。"""

    def __init__(self, defs: Sequence[CheckDef]):
        self._defs: dict[str, CheckDef] = {}
        for check in defs:
            self._validate_binding(check)
            self._defs[check.id] = check

    @classmethod
    def load(cls, directory: Path | None = None) -> CheckRegistry:
        return cls(load_checks(directory))

    # —— 供给 ——
    def checks(self) -> list[CheckDef]:
        """检测项目录（审批单展示/报告派生只读消费，按 id 排序稳定输出）。"""
        return [self._defs[k] for k in sorted(self._defs)]

    def get(self, check_id: str) -> CheckDef:
        try:
            return self._defs[check_id]
        except KeyError:
            raise PluginError(f"未知 check id: {check_id!r}") from None

    def __len__(self) -> int:
        return len(self._defs)

    # —— 工厂 ——
    def make_detector(self, check_id: str) -> Detector:
        check = self.get(check_id)
        cls = resolve_class(check.detector)
        return cls(check)  # type: ignore[no-any-return]

    def make_verifier(self, check_id: str) -> Verifier:
        check = self.get(check_id)
        cls = resolve_class(check.verifier)
        return cls(check)  # type: ignore[no-any-return]

    # —— 内部 ——
    def _validate_binding(self, check: CheckDef) -> None:
        for kind, entry, proto in (
            ("detector", check.detector, Detector),
            ("verifier", check.verifier, Verifier),
        ):
            cls = resolve_class(entry)
            try:
                instance = cls(check)
            except TypeError as e:
                raise PluginError(
                    f"check {check.id!r} 的 {kind} {entry!r} 不接受 CheckDef 构造: {e}"
                ) from e
            if not isinstance(instance, proto):
                raise PluginError(f"check {check.id!r} 的 {kind} {entry!r} 未实现 {kind} 协议")
