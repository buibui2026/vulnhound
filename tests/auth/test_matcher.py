"""授权匹配器契约测试：fail-closed 五分支（docs/contracts/02 §6 语义）。"""

from datetime import UTC, datetime, timedelta

from vulnhound.auth.matcher import AuthorizationMatcher
from vulnhound.contracts.authz import AuthorizationRecord, DenyReason

NOW = datetime(2026, 10, 1, 12, 0, 0, tzinfo=UTC)
M = AuthorizationMatcher()
REC = AuthorizationRecord(
    target_pattern="http://localhost:8080/*",
    allowed_check_ids=["sensitive-files"],
    expires_at=(NOW + timedelta(days=1)).isoformat(),
    approved_by="api:t",
)


def test_hit_and_allowed():
    r = M.match(
        [REC], "http://localhost:8080/vulnerabilities/",
        check_id="sensitive-files", now=NOW, ci=False,
    )
    assert r.allowed and r.deny is None and r.record is REC


def test_unauthorized():
    r = M.match([], "http://evil.com/", check_id=None, now=NOW, ci=False)
    assert not r.allowed and r.deny is DenyReason.UNAUTHORIZED


def test_expired():
    rec = REC.model_copy(update={"expires_at": (NOW - timedelta(days=1)).isoformat()})
    r = M.match([rec], "http://localhost:8080/", check_id=None, now=NOW, ci=False)
    assert r.deny is DenyReason.EXPIRED


def test_check_not_allowed():
    r = M.match([REC], "http://localhost:8080/", check_id="sqli-error", now=NOW, ci=False)
    assert r.deny is DenyReason.CHECK_NOT_ALLOWED


def test_ci_mode_fail_closed():
    r = M.match([], "http://localhost:8080/", check_id=None, now=NOW, ci=True)
    assert r.deny is DenyReason.CI_MODE


def test_ci_mode_with_preauth_passes():
    r = M.match([REC], "http://localhost:8080/", check_id="sensitive-files", now=NOW, ci=True)
    assert r.allowed


def test_all_keyword_needs_explicit():
    rec = REC.model_copy(update={"allowed_check_ids": "all"})
    assert M.match(
        [rec], "http://localhost:8080/", check_id="sqli-error", now=NOW, ci=False
    ).allowed


def test_no_check_id_with_whitelist_denies():
    # 授权记录限定了检测项白名单时，无 check_id 的请求按 fail-closed 拒绝
    r = M.match([REC], "http://localhost:8080/", check_id=None, now=NOW, ci=False)
    assert r.deny is DenyReason.CHECK_NOT_ALLOWED


def test_pattern_match_precedence():
    # pattern 不命中的记录不参与后续判定
    r = M.match([REC], "http://other:9000/x", check_id="sensitive-files", now=NOW, ci=False)
    assert r.deny is DenyReason.UNAUTHORIZED
