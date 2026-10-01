"""ReportGenerator 门面：store → ReportData → 文件（M1 service 接线路径）。"""

from datetime import UTC, datetime, timedelta

import pytest

from vulnhound.contracts.authz import AuthorizationRecord
from vulnhound.contracts.results import Evidence, Finding
from vulnhound.contracts.rows import HttpTraceRow
from vulnhound.contracts.state import ScanEvent
from vulnhound.contracts.vulndb import CheckDef
from vulnhound.report import ReportGenerator
from vulnhound.store.store import SqliteStore

CATALOG = {
    "sensitive-files": CheckDef(
        id="sensitive-files", name="敏感文件泄露", severity="medium",
        applies_to=["url"], payloads=[], detector="d.x", verifier="v.x",
        remediation="删除 .bak 等备份文件。", cwe="CWE-538", references=[],
    )
}


@pytest.fixture
async def seeded(tmp_path):
    async with SqliteStore(tmp_path / "t.db") as store:
        row = await store.create_scan("http://t/", requested_checks=["sensitive-files"])
        for ev in (ScanEvent.SUBMIT, ScanEvent.APPROVE, ScanEvent.SCHEDULE,
                   ScanEvent.COMPLETE):
            await store.transition_scan(row.id, ev, trigger="test")
        await store.save_authorization(AuthorizationRecord(
            target_pattern="http://t/*", allowed_check_ids=["sensitive-files"],
            expires_at=datetime.now(UTC) + timedelta(days=30), approved_by="api:test",
        ))
        await store.upsert_finding(Finding(
            id="f1", scan_id=row.id, check_id="sensitive-files",
            entry_id="http://t/.git/config", severity="medium", cwe="CWE-538",
            status="confirmed", triage_reason="备份文件可匿名读取",
        ))
        await store.save_evidence("f1", Evidence(
            id="", request_snippet="GET /.git/config",
            response_snippet="[core] repository", poc_steps=["访问 /.git/config"],
            http_trace_ids=["tr1"],
        ))
        await store.append_http_trace(HttpTraceRow(
            id="tr1", scan_id=row.id, method="GET", url="http://t/.git/config",
            status=200, latency_ms=8.0, initiator="detector:sensitive-files",
            finding_id="f1", ts=datetime.now(UTC),
        ))
        yield store, row.id


async def test_generate_writes_markdown_from_store(seeded, tmp_path):
    store, scan_id = seeded
    out = tmp_path / "reports"
    gen = ReportGenerator(store, CATALOG, out_dir=out)
    path = await gen.generate(scan_id)
    assert path == out / f"scan-{scan_id}.md" and path.exists()
    text = path.read_text()
    assert "敏感文件泄露" in text and "CWE-538" in text


async def test_generate_html_and_refresh_overwrite(seeded, tmp_path):
    store, scan_id = seeded
    gen = ReportGenerator(store, CATALOG, out_dir=tmp_path / "r")
    md = await gen.generate(scan_id)
    html = await gen.generate(scan_id, fmt="html")
    assert html.suffix == ".html" and html.exists()
    md2 = await gen.generate(scan_id, narratives={"f1": "叙事v2"})
    assert md2 == md and "叙事v2" in md2.read_text()  # refresh 覆盖同路径
