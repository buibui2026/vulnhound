"""report 模块：数据组装 + Jinja2 渲染（MD 默认 / HTML 可选）。

对外契约面：ReportGenerator.generate(scan_id, fmt) → 报告文件路径
（service 的 GET /scans/{id}/report 用例消费；叙事为可选注入数据）。
"""

from collections.abc import Mapping
from pathlib import Path

from vulnhound.contracts.protocols import Store
from vulnhound.contracts.vulndb import CheckDef
from vulnhound.report.assembler import (
    FindingDetail,
    Overview,
    ReportAssembler,
    ReportData,
)
from vulnhound.report.renderer import Format, ReportRenderer

__all__ = [
    "FindingDetail",
    "Format",
    "Overview",
    "ReportAssembler",
    "ReportData",
    "ReportGenerator",
    "ReportRenderer",
]


class ReportGenerator:
    """组装 + 渲染门面。重复调用同一 scan/格式即重渲染（refresh 语义）。"""

    def __init__(
        self,
        store: Store,
        catalog: Mapping[str, CheckDef],
        out_dir: str | Path = ".vh/reports",
    ):
        self._assembler = ReportAssembler(store, catalog)
        self._renderer = ReportRenderer(out_dir)

    async def generate(
        self,
        scan_id: str,
        *,
        fmt: Format = "md",
        narratives: Mapping[str, str] | None = None,
    ) -> Path:
        data = await self._assembler.assemble(scan_id, narratives=narratives)
        return self._renderer.render(data, fmt=fmt)
