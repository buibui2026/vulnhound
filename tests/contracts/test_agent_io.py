"""四角色 I/O 契约测试：逐字段对齐 docs/contracts/03-agent-io-schemas.md。"""

import pytest
from pydantic import ValidationError

from vulnhound.contracts.agent_io import (
    AttackOutput,
    AttackTask,
    EntryDecision,
    LoginPlan,
    NarrativeSection,
    ReconOutput,
    ReconTask,
    ReportOutput,
    ReportTask,
    TriageOutput,
    TriageTask,
)
from vulnhound.contracts.engine import BaselineResponse, Entry, Param
from vulnhound.contracts.results import Finding
from vulnhound.contracts.vulndb import CheckDef


def _entry() -> Entry:
    return Entry(id="s1:e1", url="http://t/?id=1", method="GET", entry_type="url",
                 params=[Param(name="id", location="query")])


def _baseline() -> BaselineResponse:
    return BaselineResponse(status=200, elapsed_ms=10.0, body_digest="ab", body_snippet="<html/>")


def _finding() -> Finding:
    return Finding(id="f1", scan_id="s1", check_id="sqli-error", entry_id="s1:e1",
                   severity="high", status="verified")


# —— §1 Recon ——

def test_recon_task_defaults():
    t = ReconTask(scan_id="s1", sitemap_digest="3 入口: 2 form 1 url")
    assert t.target_hint is None


def test_recon_output_priorities_and_login_plan():
    out = ReconOutput(
        decisions=[EntryDecision(entry_id="s1:e1", testable=True, reason="数字型参数",
                                 priority="high")],
        login_plan=LoginPlan(login_url="http://t/login.php", credentials_ref="dvwa.admin",
                             verify_selector="#welcome"),
    )
    assert out.decisions[0].priority == "high"
    assert out.login_plan.credentials_ref == "dvwa.admin"
    with pytest.raises(ValidationError):
        EntryDecision(entry_id="s1:e1", testable=True, reason="r", priority="urgent")


# —— §2 Attack ——

def test_attack_task_carries_entry_baseline_check():
    check_id = "sqli-error"
    t = AttackTask(scan_id="s1", finding=_finding(), check_id=check_id,
                   baseline=_baseline(), matched_signal="SQL syntax error",
                   trace_digest="3 请求 200/500/200",
                   entry_url="http://t/?id=1", entry_method="GET")
    out = AttackOutput(finding_id=t.finding.id, exploited=True,
                       severity="high", rationale="报错稳定重放，数字型盲注",
                       proof_request="GET /?id=1' OR sleep(5)--",
                       proof_response="500 You have an error in your SQL syntax")
    assert "数字型盲注" in out.rationale
    assert out.exploited is True


# —— §3 Triage ——

def test_triage_output_verdict_enum():
    t = TriageTask(scan_id="s1", finding=_finding(), baseline=_baseline(),
                   trace_digest="5 请求, 200/200/500/200/200")
    out = TriageOutput(finding_id=t.finding.id, verdict="false_positive",
                        reason="WAF 拦截页与基线仅长度差")
    assert out.verdict == "false_positive"
    with pytest.raises(ValidationError):
        TriageOutput(finding_id="f1", verdict="maybe", reason="r")


# —— §4 Report ——

def test_report_sections_scope_rule():
    ReportTask(scan_id="s1", findings=[_finding()], target_meta={"url": "http://t/"})
    out = ReportOutput(sections=[
        NarrativeSection(scope="overview", text="共 1 个确认漏洞"),
        NarrativeSection(scope="finding", finding_id="f1", text="SQL 注入细节…"),
    ])
    assert [s.scope for s in out.sections] == ["overview", "finding"]
    assert out.sections[1].finding_id == "f1"
    with pytest.raises(ValidationError):
        NarrativeSection(scope="finding", text="缺 finding_id 必须拒绝")
