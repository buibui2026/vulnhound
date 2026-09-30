"""契约数据类型冒烟测试：逐字段对齐 docs/contracts/01-data-contracts.md。"""

import pytest
from pydantic import ValidationError

from vulnhound.contracts.engine import (
    BaselineResponse,
    CandidateFinding,
    Entry,
    EntryId,
    Param,
    SessionInfo,
    SiteMap,
    Verdict,
)
from vulnhound.contracts.results import Evidence, Finding
from vulnhound.contracts.vulndb import CheckDef


def _entry(**kw):
    base = {"id": "s1:e1", "url": "http://t/?id=1", "method": "GET",
            "entry_type": "url", "params": [Param(name="id", location="query")]}
    base.update(kw); return Entry(**base)


def test_entry_literal_validation():
    with pytest.raises(ValidationError):
        _entry(entry_type="websocket")           # 非法枚举必须拒绝


def test_candidate_and_verdict_defaults():
    c = CandidateFinding(id="f1", check_id="sensitive-files", entry_id="s1:e1",
                         evidence_id="ev1", matched_signal="200 .git/HEAD", confidence="high")
    assert c.check_id == "sensitive-files"
    v = BaselineResponse(status=200, elapsed_ms=12.5, body_digest="ab", body_snippet="<html/>")
    assert v.headers == {}


def test_finding_lifecycle_enum():
    f = Finding(id="f1", scan_id="s1", check_id="sensitive-files", entry_id="s1:e1",
                severity="medium", status="candidate")
    assert f.triage_reason is None and f.evidence_ids == []
    with pytest.raises(ValidationError):
        Finding(id="f2", scan_id="s1", check_id="sensitive-files", entry_id="s1:e1",
                severity="catastrophic", status="candidate")


def test_checkdef_roundtrip():
    d = CheckDef(id="sensitive-files", name="敏感信息泄露", severity="medium",
                 applies_to=["url"], payloads=[".git/HEAD"],
                 detector="detectors.sensitive.SensitiveFilesDetector",
                 verifier="verifiers.sensitive.SensitiveFilesVerifier",
                 remediation="删除敏感文件")
    assert d.cwe is None and d.references == []


def test_entry_id_is_str_alias():
    assert EntryId is str                          # 语义化 id，类型即 str


def test_sitemap_session_verdict():
    session = SessionInfo(cookies={"sid": "x"}, headers={"Authorization": "Bearer t"},
                          established_by="config")
    sitemap = SiteMap(target_id="t1", entries=[_entry()], session=session,
                      stats={"pages_crawled": 1})
    assert sitemap.session is session and sitemap.stats == {"pages_crawled": 1}
    verdict = Verdict(candidate_id="f1", result="confirmed")
    assert verdict.evidence_ids == [] and verdict.note is None


def test_evidence_full_chain_fields():
    e = Evidence(id="ev1", request_snippet="GET /.git/HEAD",
                 response_snippet="ref: refs/heads/main",
                 poc_steps=["访问 /.git/HEAD"], http_trace_ids=["t1"])
    assert e.poc_steps == ["访问 /.git/HEAD"]


def test_package_reexports():
    import vulnhound.contracts as c

    assert c.Param is Param
    assert c.Evidence is Evidence
    assert c.CheckDef is CheckDef
