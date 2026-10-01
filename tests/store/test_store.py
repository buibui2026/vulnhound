"""store 契约测试：M0 子集（迁移事务性/授权匹配/trace 先行）+ §5 共享契约套件。"""

import tempfile
from datetime import UTC, datetime
from pathlib import Path

import pytest

from tests.contracts.bases import StoreContractTest
from vulnhound.contracts.authz import AuthorizationRecord
from vulnhound.contracts.errors import IllegalTransition
from vulnhound.contracts.protocols import Store
from vulnhound.contracts.rows import HttpTraceRow
from vulnhound.contracts.state import ScanEvent, ScanState
from vulnhound.store.store import SqliteStore


class TestSqliteStoreContract(StoreContractTest):
    """§5 存储接缝共享契约：SqliteStore 实现注册。"""

    def setup_method(self):
        self._tmpdirs: list[tempfile.TemporaryDirectory[str]] = []

    def teardown_method(self):
        for td in self._tmpdirs:
            td.cleanup()
        self._tmpdirs.clear()

    async def make_sut(self) -> Store:
        td = tempfile.TemporaryDirectory()
        self._tmpdirs.append(td)
        store = SqliteStore(Path(td.name) / "contract.db")
        await store.__aenter__()
        return store

    async def close_sut(self, sut: Store) -> None:
        await sut.__aexit__(None, None, None)  # type: ignore[attr-defined]
        for td in self._tmpdirs:
            td.cleanup()
        self._tmpdirs.clear()


@pytest.fixture
async def store(tmp_path):
    async with SqliteStore(tmp_path / "t.db") as s:
        yield s


async def test_satisfies_store_protocol(store):
    assert isinstance(store, Store)


async def test_create_and_transition(store):
    row = await store.create_scan(target_id="http://t/", requested_checks=["sensitive-files"])
    assert row.state is ScanState.CREATED
    row = await store.transition_scan(row.id, ScanEvent.SUBMIT, trigger="api", reason=None)
    assert row.state is ScanState.AWAITING_APPROVAL
    snap = await store.get_scan(row.id)
    assert snap.state is ScanState.AWAITING_APPROVAL
    with pytest.raises(IllegalTransition):
        await store.transition_scan(row.id, ScanEvent.COMPLETE, trigger="api")  # 非法迁移拒绝


async def test_transition_writes_event(store):
    row = await store.create_scan(target_id="http://t/", requested_checks=[])
    await store.transition_scan(row.id, ScanEvent.SUBMIT, trigger="api", reason="miss")
    tv = await store.get_trace_timeline(row.id)
    assert len(tv.events) == 1 and tv.events[0].to_state == ScanState.AWAITING_APPROVAL


async def test_illegal_transition_leaves_no_residue(store):
    row = await store.create_scan(target_id="http://t/", requested_checks=[])
    with pytest.raises(IllegalTransition):
        await store.transition_scan(row.id, ScanEvent.COMPLETE, trigger="api")
    assert (await store.get_scan(row.id)).state is ScanState.CREATED
    tv = await store.get_trace_timeline(row.id)
    assert tv.events == []  # 回滚零残留（不变量 B）


async def test_authorization_match_and_revoke(store):
    rec = AuthorizationRecord(
        target_pattern="http://localhost:8080/*",
        allowed_check_ids=["sensitive-files"],
        expires_at="2099-01-01T00:00:00",
        approved_by="api:test",
    )
    await store.save_authorization(rec)
    hits = await store.match_authorizations("http://localhost:8080/index.php")
    assert len(hits) == 1 and hits[0].approved_by == "api:test"
    await store.revoke_authorization("http://localhost:8080/*")
    assert await store.match_authorizations("http://localhost:8080/index.php") == []


async def test_http_trace_append_returns_id(store):
    row = await store.create_scan(target_id="http://t/", requested_checks=[])
    t = HttpTraceRow(
        id="", scan_id=row.id, method="GET", url="http://t/",
        status=None, latency_ms=None, initiator="probe", finding_id=None,
        ts=datetime.now(UTC),
    )
    tid = await store.append_http_trace(t)
    assert tid
    tv = await store.get_trace_timeline(row.id)
    assert any(x.id == tid for x in tv.http_traces)


async def test_list_scans_filters_by_state(store):
    a = await store.create_scan(target_id="http://a/", requested_checks=[])
    await store.create_scan(target_id="http://b/", requested_checks=[])
    await store.transition_scan(a.id, ScanEvent.SUBMIT, trigger="api")
    awaiting = await store.list_scans(states=[ScanState.AWAITING_APPROVAL])
    assert [r.id for r in awaiting] == [a.id]


async def test_transition_missing_scan_raises_scan_not_found(store):
    from vulnhound.contracts.errors import ScanNotFound

    with pytest.raises(ScanNotFound):  # 不得被 OperationalError 顶替
        await store.transition_scan("no-such-scan", ScanEvent.SUBMIT, trigger="api")


async def test_fail_scan_preserves_approval_request(store):
    """M0 终审 Important-4：fail_scan 的错误上下文与审批单分字段存，互不覆盖。"""
    from vulnhound.contracts.authz import ApprovalRequest, Scope

    row = await store.create_scan(target_id="http://t/", requested_checks=["c1"])
    await store.transition_scan(row.id, ScanEvent.SUBMIT, trigger="api")
    await store.save_approval_request(row.id, ApprovalRequest(
        target="http://t/", scope=Scope(), requested_check_ids=["c1"],
        expires_options=[7, 30],
    ))
    await store.transition_scan(row.id, ScanEvent.APPROVE, trigger="api")
    await store.transition_scan(row.id, ScanEvent.SCHEDULE, trigger="scheduler")

    failed = await store.fail_scan(row.id, "RuntimeError: boom")
    assert failed.state is ScanState.FAILED
    assert failed.error_ctx == "RuntimeError: boom"
    req = await store.get_approval_request(row.id)  # 修复前：ValidationError → 500
    assert req.target == "http://t/"


async def test_v1_db_with_approval_in_error_ctx_migrates(tmp_path):
    """v1 旧库（审批单存于 error_ctx）升级 v2 时搬迁到 approval_json。"""
    import json
    import sqlite3

    db = tmp_path / "v1.db"
    async with SqliteStore(db) as s:
        row = await s.create_scan(target_id="http://t/", requested_checks=["c1"])
    con = sqlite3.connect(db)
    approval = {"target": "http://t/", "scope": {"exclude_paths": [], "max_rate": 5},
                "requested_check_ids": ["c1"], "expires_options": [7]}
    con.execute("UPDATE scans SET error_ctx=? WHERE id=?",
                (json.dumps(approval), row.id))
    con.execute("PRAGMA user_version=1")
    con.commit()
    con.close()

    async with SqliteStore(db) as s:
        req = await s.get_approval_request(row.id)
        assert req.target == "http://t/"
        assert (await s.get_scan(row.id)).error_ctx is None  # 搬迁后 error_ctx 还原
