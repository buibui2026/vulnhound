"""ReportService：报告取用例（M1 = md；html M5）。"""

from pathlib import Path
from typing import cast

from vulnhound.contracts.protocols import Store
from vulnhound.report import Format, ReportGenerator


class ReportService:
    def __init__(self, store: Store, generator: ReportGenerator):
        self._store = store
        self._generator = generator

    async def render(self, scan_id: str, *, fmt: str = "md") -> Path:
        await self._store.get_scan(scan_id)  # 无则 ScanNotFound → 404
        return await self._generator.generate(
            scan_id, fmt=cast(Format, "html" if fmt == "html" else "md"))
