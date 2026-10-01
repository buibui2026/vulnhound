"""report 渲染器：Jinja2 MD/HTML、叙事降级、HTML 转义、渲染失败 JSON 兜底。"""

from datetime import UTC, datetime

import pytest

from vulnhound.contracts.results import Evidence, Finding
from vulnhound.contracts.rows import HttpTraceRow
from vulnhound.contracts.state import ScanState
from vulnhound.contracts.vulndb import CheckDef
from vulnhound.report.assembler import FindingDetail, Overview, ReportData
from vulnhound.report.renderer import ReportRenderer

CHECK = CheckDef(
    id="sqli-error", name="SQL 注入（报错型）", severity="critical",
    applies_to=["url"], payloads=["' OR 1=1--"],
    detector="detectors.sqli.ErrorBasedDetector", verifier="verifiers.sqli",
    remediation="使用参数化查询，禁止拼接 SQL。", cwe="CWE-89",
    references=["https://owasp.org/www-community/attacks/SQL_Injection"],
)


def _data(*, narrative: str | None = None,
          evil_url: str = "http://t/x", evil_snippet: str = "ok") -> ReportData:
    detail = FindingDetail(
        finding=Finding(
            id="f1", scan_id="s1", check_id="sqli-error", entry_id="http://t/?id=1",
            severity="critical", cwe="CWE-89", status="confirmed",
            triage_reason="响应含 SQL 语法错误回显，判定成立",
        ),
        check=CHECK,
        evidence=[Evidence(
            id="e1", request_snippet=f"GET /v.php?id={evil_snippet}",
            response_snippet=f"You have an error in your SQL syntax: {evil_snippet}",
            poc_steps=["打开目标页面", f"注入 {evil_snippet}"], http_trace_ids=["tr1"],
        )],
        poc_steps=["打开目标页面", f"注入 {evil_snippet}"],
        http_traces=[HttpTraceRow(
            id="tr1", scan_id="s1", method="GET", url=evil_url,
            status=500, latency_ms=12.5, initiator="detector:sqli-error",
            finding_id="f1", ts=datetime(2026, 10, 1, tzinfo=UTC),
        )],
        narrative=narrative,
    )
    return ReportData(
        overview=Overview(
            scan_id="s1", target="http://t/", state=ScanState.COMPLETED,
            created_at=datetime(2026, 10, 1, tzinfo=UTC),
            completed_at=datetime(2026, 10, 1, 12, 0, tzinfo=UTC),
            request_count=42,
            findings_by_status={"confirmed": 1},
            confirmed_by_severity={"critical": 1},
        ),
        confirmed=[detail],
        needs_review=[],
        skipped_checks=["cmd-injection"],
        trace_index=detail.http_traces,
        generated_at=datetime(2026, 10, 1, 12, 1, tzinfo=UTC),
    )


def test_renders_markdown_golden_sections(tmp_path):
    r = ReportRenderer(out_dir=tmp_path)
    path = r.render(_data(), fmt="md")
    assert path == tmp_path / "scan-s1.md" and path.exists()
    text = path.read_text()
    # 金样：固定 fixture → 关键段落逐一可断言
    assert "http://t/" in text and "42" in text               # 概览：目标 + 请求数
    assert "critical" in text                                  # 风险分布
    assert "SQL 注入（报错型）" in text                         # vulndb 检测项名
    assert "CWE-89" in text
    assert "https://owasp.org/www-community/attacks/SQL_Injection" in text
    assert "使用参数化查询，禁止拼接 SQL。" in text              # 修复建议
    assert "打开目标页面" in text                               # POC 步骤
    assert "判定成立" in text                                   # triage 理由
    assert "tr1" in text                                       # trace 锚点
    assert "cmd-injection" in text                             # 附录：未授权未执行


def test_missing_narrative_degrades_with_marker(tmp_path):
    r = ReportRenderer(out_dir=tmp_path)
    text = r.render(_data(), fmt="md").read_text()
    assert "本段无 AI 叙事" in text


def test_narrative_rendered_when_present(tmp_path):
    r = ReportRenderer(out_dir=tmp_path)
    text = r.render(_data(narrative="该注入可读取 users 表全部数据。"), fmt="md").read_text()
    assert "该注入可读取 users 表全部数据。" in text


def test_html_escapes_untrusted_content(tmp_path):
    """HTML 报告必须转义目标来源内容（URL/证据片段），防报告 XSS。"""
    r = ReportRenderer(out_dir=tmp_path)
    text = r.render(_data(
        evil_url='http://t/?q=<script>alert(1)</script>',
        evil_snippet="<script>alert(1)</script>",
    ), fmt="html").read_text()
    assert "<script>" not in text
    assert "&lt;script&gt;" in text


def test_render_failure_dumps_raw_json_never_loses_data(tmp_path, monkeypatch):
    """模板渲染失败：原始数据 JSON 落盘后再抛（报告永不丢数据）。"""
    import jinja2

    r = ReportRenderer(out_dir=tmp_path)
    monkeypatch.setattr(
        jinja2.Environment, "get_template",
        lambda self, name: (_ for _ in ()).throw(jinja2.TemplateError("boom")),
    )
    with pytest.raises(jinja2.TemplateError):
        r.render(_data(), fmt="md")
    dump = tmp_path / "scan-s1.json"
    assert dump.exists()  # 兜底数据在
    restored = ReportData.model_validate_json(dump.read_text())
    assert restored.overview.scan_id == "s1"


def test_rerender_overwrites_same_path(tmp_path):
    r = ReportRenderer(out_dir=tmp_path)
    p1 = r.render(_data(), fmt="md")
    p2 = r.render(_data(narrative="第二次叙事"), fmt="md")
    assert p1 == p2  # refresh 语义：同路径覆盖
    assert "第二次叙事" in p2.read_text()
