"""契约数据类型冒烟测试：逐字段对齐 docs/contracts/01 与 04-service-api §1。"""

import pytest
from pydantic import ValidationError

from vulnhound.contracts.authz import (
    AuthorizationRecord,
    DenyReason,
    GuardDecision,
    OutboundRequest,
    Scope,
)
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
from vulnhound.contracts.llm import LLMResponse, Usage
from vulnhound.contracts.protocols import GateKeeper, Store
from vulnhound.contracts.results import Evidence, Finding
from vulnhound.contracts.rows import ScanRow
from vulnhound.contracts.service_io import StartScanRequest
from vulnhound.contracts.state import ScanPhase, ScanState
from vulnhound.contracts.tools import Permission, ToolResult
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


def test_authz_record_shape():
    r = AuthorizationRecord(target_pattern="http://localhost:8080/*",
                            allowed_check_ids=["sensitive-files"],
                            expires_at="2026-11-01T00:00:00", approved_by="api:yangkun")
    assert r.scope.max_rate == 5 and r.scope.exclude_paths == []
    assert GuardDecision(allowed=False, deny_reason=DenyReason.CI_MODE).retry_after_ms is None


def test_deny_reason_members():
    expected = {"unauthorized", "expired", "check_not_allowed", "ci_mode", "rate_limited"}
    assert {m.value for m in DenyReason} >= expected


def test_outbound_request_body_compatible_defaults():
    """A 线兼容新增（§8 带默认值）：GET 型出站不受影响；POST 型可携带请求体。"""
    r = OutboundRequest(url="http://t/", method="GET", initiator="probe")
    assert r.body is None and r.content_type is None
    posted = OutboundRequest(url="http://t/u", method="POST", initiator="detector:file-upload",
                             body="a=1", content_type="application/x-www-form-urlencoded")
    assert posted.body == "a=1"


def test_param_and_candidate_a_line_extensions():
    """A 线兼容新增：Param.value（表单重放）/ CandidateFinding.trigger_request+matched_param。"""
    p = Param(name="id", location="query")
    assert p.value is None
    c = CandidateFinding(id="f1", check_id="sqli-error", entry_id="s1:e1",
                         evidence_id="ev1", matched_signal="MySQL 正则", confidence="high")
    assert c.trigger_request is None and c.matched_param is None
    c2 = CandidateFinding(id="f2", check_id="sqli-error", entry_id="s1:e1",
                          evidence_id="ev2", matched_signal="MySQL 正则", confidence="high",
                          matched_param="id",
                          trigger_request=OutboundRequest(url="http://t/?id=1'", method="GET",
                                                          initiator="detector:sqli-error"))
    assert c2.trigger_request.url == "http://t/?id=1'"


def test_permission_members():
    assert {m.value for m in Permission} == {"safe", "network", "destructive"}


def test_tool_result_defaults():
    r = ToolResult(ok=True, content="{}")
    assert r.truncated is False and r.error is None and r.trace_id is None


def test_llm_response_finish_reason():
    r = LLMResponse(content="ok", finish_reason="stop",
                    usage=Usage(prompt_tokens=10, completion_tokens=2))
    assert r.finish_reason == "stop" and r.content == "ok"
    with pytest.raises(ValidationError):
        LLMResponse(content="x", finish_reason="bogus",
                    usage=Usage(prompt_tokens=1, completion_tokens=1))


def test_scan_row_construct():
    row = ScanRow(id="s1", target_id="t1", state=ScanState.RUNNING, phase=ScanPhase.DETECT,
                  created_at="2026-10-01T00:00:00", updated_at="2026-10-01T00:01:00")
    assert row.state is ScanState.RUNNING and row.error_ctx is None


def test_start_scan_request_defaults():
    req = StartScanRequest(targets=["http://localhost:8080/"])
    assert req.checks is None and req.ci is False and req.max_concurrency == 3


def test_package_reexports():
    import vulnhound.contracts as c

    assert c.Param is Param
    assert c.Evidence is Evidence
    assert c.CheckDef is CheckDef


def test_package_reexports_all_domains():
    import vulnhound.contracts as c

    assert c.Scope is Scope
    for name in ("AuthorizationRecord", "ApprovalRequest", "ApprovalDecision", "OutboundRequest",
                 "DenyReason", "GuardDecision", "Permission", "ToolCtx", "ToolError", "ToolResult",
                 "ToolCall", "LLMMessage", "Usage", "LLMResponse", "ScanRow", "ScanEventRow",
                 "HttpTraceRow", "AgentTraceRow", "AgentEventRow", "AgentEventType",
                 "StartScanRequest", "ScanRef", "ScanSnapshot",
                 "TraceView", "ApprovalView",
                 # B 线补充：四角色 I/O（docs/contracts/03）与技能域（docs/contracts/01 §8）
                 "ReconTask", "ReconOutput", "AttackTask", "AttackOutput",
                 "TriageTask", "TriageOutput", "ReportTask", "ReportOutput",
                 "EntryDecision", "LoginPlan", "NarrativeSection",
                 "SkillMeta", "SkillContent"):
        assert hasattr(c, name), f"contracts 缺少导出: {name}"


def test_protocols_are_runtime_checkable():
    """@runtime_checkable 生效 = 不继承任何基类的结构化实现可被 isinstance 匹配。"""

    class _FakeStore:  # 按 Store 协议签名实现全部方法（纯结构，无继承）
        async def create_scan(self, target_id, requested_checks): ...
        async def transition_scan(self, scan_id, event, *, trigger,
                                  reason=None, phase=None): ...
        async def get_scan(self, scan_id): ...
        async def save_approval_request(self, scan_id, req): ...
        async def get_approval_request(self, scan_id): ...
        async def fail_scan(self, scan_id, error_ctx): ...
        async def list_scans(self, states=None): ...
        async def save_authorization(self, rec): ...
        async def match_authorizations(self, url): ...
        async def list_authorizations(self): ...
        async def revoke_authorization(self, target_pattern): ...
        async def save_plugin_registration(self, reg): ...
        async def list_plugin_registrations(self, kind): ...
        async def remove_plugin_registration(self, kind, name): ...
        async def append_http_trace(self, row): ...
        async def append_agent_trace(self, row): ...
        async def append_agent_event(self, scan_id, role, seq, event_type, payload): ...
        async def get_agent_events(self, scan_id, role=None): ...
        async def update_http_trace(self, trace_id, *, status, latency_ms): ...
        async def save_evidence(self, finding_id, ev): ...
        async def upsert_finding(self, f): ...
        async def get_findings(self, scan_id, statuses=None): ...
        async def get_trace_timeline(self, scan_id, finding_id=None): ...
        async def get_finding_chain(self, finding_id): ...

    class _FakeGateKeeper:  # 按 GateKeeper 协议签名实现全部方法
        async def check(self, req, *, ci=None): ...
        async def send(self, req, *, session=None, timeout=30.0): ...
        async def request_approval(self, req): ...
        async def record_approval(self, decision, req): ...

    assert isinstance(_FakeStore(), Store)
    assert isinstance(_FakeGateKeeper(), GateKeeper)
    assert not isinstance(object(), Store)  # 负向：缺成员不得匹配，检查非空转


def test_store_protocol_covers_agent_trace():
    """§5 契约：append_agent_trace 必须在协议里（M2 agents 写入用），缺它不算 Store。"""

    class _NoAgentTraceStore:
        async def create_scan(self, target_id, requested_checks): ...
        async def transition_scan(self, scan_id, event, *, trigger,
                                  reason=None, phase=None): ...
        async def get_scan(self, scan_id): ...
        async def save_approval_request(self, scan_id, req): ...
        async def get_approval_request(self, scan_id): ...
        async def fail_scan(self, scan_id, error_ctx): ...
        async def list_scans(self, states=None): ...
        async def save_authorization(self, rec): ...
        async def match_authorizations(self, url): ...
        async def list_authorizations(self): ...
        async def revoke_authorization(self, target_pattern): ...
        async def append_http_trace(self, row): ...
        async def update_http_trace(self, trace_id, *, status, latency_ms): ...
        async def save_evidence(self, ev): ...
        async def upsert_finding(self, f): ...
        async def get_findings(self, scan_id, statuses=None): ...
        async def get_trace_timeline(self, scan_id, finding_id=None): ...
        async def get_finding_chain(self, finding_id): ...

    assert not isinstance(_NoAgentTraceStore(), Store)


def test_protocols_reexported():
    import vulnhound.contracts as c

    assert c.Store is Store and c.GateKeeper is GateKeeper
    for name in ("Detector", "Verifier", "Tool", "LLMClient", "EngineCtx", "GateSender"):
        assert hasattr(c, name), f"contracts 缺少导出: {name}"


def test_bases_importable():
    import tests.contracts.bases as b  # noqa: F401
