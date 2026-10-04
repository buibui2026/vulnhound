"""agent_events 表测试（M6 §6 数据模型）：CRUD / role 过滤 / seq 排序 / 旧库升级。"""

import pytest

from vulnhound.contracts.protocols import Store
from vulnhound.store.store import SqliteStore


@pytest.fixture
async def store(tmp_path):
    async with SqliteStore(tmp_path / "t.db") as s:
        yield s


async def test_append_and_get_roundtrip(store):
    row = await store.create_scan(target_id="http://t/", requested_checks=[])
    await store.append_agent_event(row.id, "recon", 1, "task_start",
                                   {"task_json": {"scan_id": row.id}})
    await store.append_agent_event(row.id, "recon", 2, "llm_call",
                                   {"turn": 1, "tokens_in": 10, "tokens_out": 5,
                                    "decision": "text", "message_digest": "ab12"})
    events = await store.get_agent_events(row.id)
    assert [e.seq for e in events] == [1, 2]
    assert events[0].event_type == "task_start"
    assert events[0].role == "recon" and events[0].scan_id == row.id
    assert events[0].payload == {"task_json": {"scan_id": row.id}}
    assert events[0].id and events[0].ts  # id/ts 由 store 补齐
    assert events[1].payload["decision"] == "text"


async def test_role_filter_and_seq_order(store):
    row = await store.create_scan(target_id="http://t/", requested_checks=[])
    # 乱序写入三角色事件：查询必须按 role 分组内 seq 递增
    await store.append_agent_event(row.id, "triage", 2, "tool_call",
                                   {"tool_name": "get_findings"})
    await store.append_agent_event(row.id, "recon", 2, "llm_call", {"turn": 1})
    await store.append_agent_event(row.id, "triage", 1, "task_start", {"task_json": {}})
    await store.append_agent_event(row.id, "recon", 1, "task_start", {"task_json": {}})

    only_recon = await store.get_agent_events(row.id, role="recon")
    assert [e.role for e in only_recon] == ["recon", "recon"]
    assert [e.seq for e in only_recon] == [1, 2]  # seq 排序而非写入顺序

    only_triage = await store.get_agent_events(row.id, role="triage")
    assert [e.seq for e in only_triage] == [1, 2]

    all_events = await store.get_agent_events(row.id)  # 不带 role：角色分组 + 组内 seq
    assert [(e.role, e.seq) for e in all_events] == [
        ("recon", 1), ("recon", 2), ("triage", 1), ("triage", 2)]


async def test_events_are_scan_scoped(store):
    a = await store.create_scan(target_id="http://a/", requested_checks=[])
    b = await store.create_scan(target_id="http://b/", requested_checks=[])
    await store.append_agent_event(a.id, "recon", 1, "task_start", {})
    assert await store.get_agent_events(b.id) == []  # scan 隔离


async def test_satisfies_store_protocol(store):
    """协议扩展后 SqliteStore 仍满足 runtime_checkable Store（结构化类型）。"""
    assert isinstance(store, Store)


async def test_v2_db_upgrades_to_agent_events(tmp_path):
    """v2 旧库（无 agent_events 表）打开时迁移建表，事件可写入读回。"""
    import sqlite3

    db = tmp_path / "v2.db"
    async with SqliteStore(db) as s:  # 先以当前版本建库
        row = await s.create_scan(target_id="http://t/", requested_checks=[])
    con = sqlite3.connect(db)
    con.execute("DROP TABLE agent_events")  # 模拟 v2 旧库
    con.execute("PRAGMA user_version=2")
    con.commit()
    con.close()

    async with SqliteStore(db) as s:
        version = (await s.db.execute_fetchall("PRAGMA user_version"))[0][0]
        assert version >= 3  # v2 库向前迁移（当前 schema v4：含 agent_gate 列）
        await s.append_agent_event(row.id, "report", 1, "done",
                                   {"total_turns": 2, "total_tokens": 30, "total_tools": 1})
        events = await s.get_agent_events(row.id)
        assert [e.event_type for e in events] == ["done"]
        assert events[0].payload["total_turns"] == 2
