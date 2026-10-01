"""报告数据组装：store 查询 → ReportData 渲染上下文。

vulndb 目录与叙事段落均注入（叙事是数据不是依赖——缺 Report Agent 时纯模板照出）。
"""

from collections.abc import Mapping
from datetime import UTC, datetime

from pydantic import BaseModel

from vulnhound.contracts.protocols import Store
from vulnhound.contracts.results import Evidence, Finding, Severity
from vulnhound.contracts.rows import HttpTraceRow
from vulnhound.contracts.state import ScanState
from vulnhound.contracts.vulndb import CheckDef

_SEVERITY_ORDER: dict[str, int] = {"critical": 0, "high": 1, "medium": 2, "low": 3}


class Overview(BaseModel):
    """报告第一屏：目标、时间窗、请求数、风险分布。"""

    scan_id: str
    target: str
    state: ScanState
    created_at: datetime
    completed_at: datetime | None
    request_count: int
    findings_by_status: dict[str, int]
    confirmed_by_severity: dict[str, int]


class FindingDetail(BaseModel):
    """单条 finding 的完整展示材料（证据链锚到 http_trace）。"""

    finding: Finding
    check: CheckDef | None  # vulndb 目录缺条目时 None，报告仍出
    evidence: list[Evidence]
    poc_steps: list[str]
    http_traces: list[HttpTraceRow]
    narrative: str | None = None  # Report Agent 叙事；None → 模板降级标注


class ReportData(BaseModel):
    """渲染器输入：数据与模板分离（12-report 契约）。"""

    overview: Overview
    confirmed: list[FindingDetail]  # severity 降序
    needs_review: list[FindingDetail]
    skipped_checks: list[str]  # 附录：未授权未执行（透明性）
    trace_index: list[HttpTraceRow]
    generated_at: datetime


class ReportAssembler:
    """只读 store，无副作用；每次 assemble 反映库内最新状态（可重渲染）。"""

    def __init__(self, store: Store, catalog: Mapping[str, CheckDef]):
        self._store = store
        self._catalog = catalog

    async def assemble(
        self, scan_id: str, *, narratives: Mapping[str, str] | None = None
    ) -> ReportData:
        scan = await self._store.get_scan(scan_id)
        timeline = await self._store.get_trace_timeline(scan_id)
        findings = await self._store.get_findings(scan_id)

        confirmed = sorted(
            (f for f in findings if f.status == "confirmed"),
            key=lambda f: _SEVERITY_ORDER.get(f.severity, len(_SEVERITY_ORDER)),
        )
        needs_review = [f for f in findings if f.status == "needs_review"]
        confirmed_details = [
            await self._detail(f, narratives or {}) for f in confirmed
        ]
        review_details = [await self._detail(f, narratives or {}) for f in needs_review]

        return ReportData(
            overview=Overview(
                scan_id=scan_id,
                target=scan.target_id,
                state=scan.state,
                created_at=scan.created_at,
                completed_at=timeline.events[-1].ts if timeline.events else None,
                request_count=len(timeline.http_traces),
                findings_by_status=self._count_by(findings, "status"),
                confirmed_by_severity=self._count_by(confirmed, "severity"),
            ),
            confirmed=confirmed_details,
            needs_review=review_details,
            skipped_checks=await self._skipped_checks(scan.target_id,
                                                     scan.requested_checks),
            trace_index=timeline.http_traces,
            generated_at=datetime.now(UTC),
        )

    async def _detail(
        self, f: Finding, narratives: Mapping[str, str]
    ) -> FindingDetail:
        chain = await self._store.get_finding_chain(f.id)
        return FindingDetail(
            finding=f,
            check=self._catalog.get(f.check_id),
            evidence=chain.evidence,
            poc_steps=[s for ev in chain.evidence for s in ev.poc_steps],
            http_traces=chain.http_traces,
            narrative=narratives.get(f.id),
        )

    async def _skipped_checks(
        self, target: str, requested: list[str]
    ) -> list[str]:
        """请求了但清单不允许的检测项。过期与否由门卫判定，此处只做透明性罗列。"""
        records = await self._store.match_authorizations(target)
        allowed: set[str] = set()
        for r in records:
            if r.allowed_check_ids == "all":
                return []  # 显式全量授权：无未授权项
            allowed.update(r.allowed_check_ids)
        return [c for c in requested if c not in allowed]

    @staticmethod
    def _count_by(findings: list[Finding], attr: str) -> dict[str, int]:
        counts: dict[str, int] = {}
        for f in findings:
            key = getattr(f, attr)
            counts[key] = counts.get(key, 0) + 1
        return counts


__all__ = ["FindingDetail", "Overview", "ReportAssembler", "ReportData", "Severity"]
