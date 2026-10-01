"""report 组装器：store 数据 → ReportData（渲染上下文），vulndb/叙事注入。"""

from datetime import UTC, datetime, timedelta

import pytest

from vulnhound.contracts.authz import AuthorizationRecord
from vulnhound.contracts.results import Evidence, Finding
from vulnhound.contracts.rows import HttpTraceRow
from vulnhound.contracts.state import ScanEvent, ScanPhase
from vulnhound.contracts.vulndb import CheckDef
from vulnhound.report.assembler import ReportAssembler
from vulnhound.store.store import SqliteStore


def _check(cid: str, severity: str = "high") -> CheckDef:
    return CheckDef(
        id=cid, name=f"{cid} 名称", severity=severity,  # type: ignore[arg-type]
        applies_to=["url"], payloads=["{{canary}}"],
        detector="detectors.x", verifier="verifiers.x",
        remediation=f"{cid} 的修复建议", cwe="CWE-79",
        references=["https://owasp.org/"],
    )


CATALOG = {c.id: c for c in [
    _check("sensitive-files", "medium"),
    _check("sqli-error", "critical"),
    _check("xss-reflected", "high"),
    _check("cmd-injection", "high"),  # 未授权 → 附录
]}


@pytest.fixture
async def store(tmp_path):
    async with SqliteStore(tmp_path / "t.db") as s:
        yield s


async def _seed_scan(store, requested: list[str]) -> str:
    row = await store.create_scan("http://t/", requested_checks=requested)
    for ev in (ScanEvent.SUBMIT, ScanEvent.APPROVE, ScanEvent.SCHEDULE,
               ScanEvent.COMPLETE):
        phase = ScanPhase.REPORT if ev is ScanEvent.COMPLETE else None
        await store.transition_scan(row.id, ev, trigger="test", phase=phase)
    return row.id


async def _seed_finding(store, scan_id, *, fid, check_id, status, severity,
                        with_evidence=True):
    await store.upsert_finding(Finding(
        id=fid, scan_id=scan_id, check_id=check_id, entry_id=f"http://t/{fid}",
        severity=severity, cwe="CWE-79", status=status, triage_reason="agent 判定理由",
    ))
    if with_evidence:
        await store.save_evidence(fid, Evidence(
            id="", request_snippet=f"GET /{fid}", response_snippet=f"resp-{fid}",
            poc_steps=[f"步骤1-{fid}", f"步骤2-{fid}"], http_trace_ids=[f"tr-{fid}"],
        ))
    await store.append_http_trace(HttpTraceRow(
        id=f"tr-{fid}", scan_id=scan_id, method="GET", url=f"http://t/{fid}",
        status=200, latency_ms=3.0, initiator=f"detector:{check_id}", finding_id=fid,
        ts=datetime.now(UTC),
    ))


async def _seed_authorization(store, checks) -> None:
    await store.save_authorization(AuthorizationRecord(
        target_pattern="http://t/*", allowed_check_ids=checks,
        expires_at=datetime.now(UTC) + timedelta(days=30), approved_by="api:test",
    ))


async def test_assembles_confirmed_sorted_and_derives_vulndb_copy(store):
    scan_id = await _seed_scan(store, ["sensitive-files", "sqli-error", "xss-reflected"])
    await _seed_authorization(store, ["sensitive-files", "sqli-error", "xss-reflected"])
    await _seed_finding(store, scan_id, fid="f-med", check_id="sensitive-files",
                        status="confirmed", severity="medium")
    await _seed_finding(store, scan_id, fid="f-crit", check_id="sqli-error",
                        status="confirmed", severity="critical")
    await _seed_finding(store, scan_id, fid="f-review", check_id="xss-reflected",
                        status="needs_review", severity="high")

    asm = ReportAssembler(store, catalog=CATALOG)
    data = await asm.assemble(scan_id)

    assert data.overview.scan_id == scan_id
    assert data.overview.target == "http://t/"
    assert [d.finding.id for d in data.confirmed] == ["f-crit", "f-med"]  # severity 降序
    assert [d.finding.id for d in data.needs_review] == ["f-review"]
    assert data.overview.confirmed_by_severity == {"critical": 1, "medium": 1}
    assert data.overview.findings_by_status["needs_review"] == 1
    assert data.overview.request_count == 3  # http_trace 计数

    crit = data.confirmed[0]
    assert crit.check is not None and crit.check.remediation == "sqli-error 的修复建议"
    assert crit.evidence[0].poc_steps == ["步骤1-f-crit", "步骤2-f-crit"]
    assert [t.id for t in crit.http_traces] == ["tr-f-crit"]  # 证据链锚点
    assert crit.finding.triage_reason == "agent 判定理由"
    assert crit.narrative is None  # 无叙事注入 → None（渲染层降级标注）


async def test_skipped_checks_lands_in_appendix(store):
    """未授权未执行的检测项必须出现在数据里（透明性附录）。"""
    scan_id = await _seed_scan(store, ["sensitive-files", "cmd-injection"])
    await _seed_authorization(store, ["sensitive-files"])  # cmd-injection 未授权
    await _seed_finding(store, scan_id, fid="f1", check_id="sensitive-files",
                        status="confirmed", severity="medium")

    data = await ReportAssembler(store, catalog=CATALOG).assemble(scan_id)
    assert data.skipped_checks == ["cmd-injection"]


async def test_all_authorization_means_no_skips(store):
    scan_id = await _seed_scan(store, ["sensitive-files", "cmd-injection"])
    await _seed_authorization(store, "all")
    await _seed_finding(store, scan_id, fid="f1", check_id="sensitive-files",
                        status="confirmed", severity="medium")

    data = await ReportAssembler(store, catalog=CATALOG).assemble(scan_id)
    assert data.skipped_checks == []


async def test_narratives_attached_when_provided(store):
    scan_id = await _seed_scan(store, ["sqli-error"])
    await _seed_authorization(store, ["sqli-error"])
    await _seed_finding(store, scan_id, fid="f1", check_id="sqli-error",
                        status="confirmed", severity="critical")

    data = await ReportAssembler(store, catalog=CATALOG).assemble(
        scan_id, narratives={"f1": "该注入可被利用读取全库。"}
    )
    assert data.confirmed[0].narrative == "该注入可被利用读取全库。"


async def test_unknown_check_id_still_renders_with_none(store):
    """vulndb 目录缺条目：finding 照样组装（check=None），报告不静默丢数据。"""
    scan_id = await _seed_scan(store, ["sensitive-files"])
    await _seed_authorization(store, ["sensitive-files"])
    await _seed_finding(store, scan_id, fid="f1", check_id="ghost-check",
                        status="confirmed", severity="low")

    data = await ReportAssembler(store, catalog=CATALOG).assemble(scan_id)
    assert data.confirmed[0].check is None


async def test_missing_scan_raises(store):
    from vulnhound.contracts.errors import ScanNotFound

    with pytest.raises(ScanNotFound):
        await ReportAssembler(store, catalog=CATALOG).assemble("no-such-scan")
