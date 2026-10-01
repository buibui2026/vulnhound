"""store 迁移与健壮性：版本化迁移、损坏库 fail-fast、WAL 并发冒烟。"""

import asyncio
import sqlite3

import pytest

from vulnhound.contracts.errors import StoreCorrupted
from vulnhound.contracts.rows import HttpTraceRow
from vulnhound.store.migrations import SCHEMA_VERSION
from vulnhound.store.store import SqliteStore


def _user_version(db_path) -> int:
    con = sqlite3.connect(db_path)
    try:
        return con.execute("PRAGMA user_version").fetchone()[0]
    finally:
        con.close()


async def test_open_records_schema_version(tmp_path):
    db = tmp_path / "t.db"
    async with SqliteStore(db):
        pass
    assert _user_version(db) == SCHEMA_VERSION


async def test_reopen_existing_db_is_idempotent(tmp_path):
    db = tmp_path / "t.db"
    async with SqliteStore(db) as s:
        row = await s.create_scan(target_id="http://t/", requested_checks=[])
        tid = await s.append_http_trace(HttpTraceRow(
            id="", scan_id=row.id, method="GET", url="http://t/a",
            status=200, latency_ms=1.0, initiator="probe", finding_id=None,
            ts=__import__("datetime").datetime.now(__import__("datetime").UTC),
        ))
    async with SqliteStore(db) as s:
        tv = await s.get_trace_timeline(row.id)
    assert any(t.id == tid for t in tv.http_traces)  # 数据经重开不丢


async def test_legacy_unversioned_db_migrates_forward(tmp_path):
    """M0 旧库（有表、user_version=0）打开后补记版本，不重建不丢数。"""
    db = tmp_path / "legacy.db"
    async with SqliteStore(db) as s:
        row = await s.create_scan(target_id="http://t/", requested_checks=[])
    con = sqlite3.connect(db)
    con.execute("PRAGMA user_version=0")  # 模拟未记版本的 M0 库
    con.commit()
    con.close()
    async with SqliteStore(db) as s:
        assert (await s.get_scan(row.id)).id == row.id
    assert _user_version(db) == SCHEMA_VERSION


async def test_future_schema_version_rejected(tmp_path):
    db = tmp_path / "future.db"
    async with SqliteStore(db):
        pass
    con = sqlite3.connect(db)
    con.execute(f"PRAGMA user_version={SCHEMA_VERSION + 1}")
    con.commit()
    con.close()
    with pytest.raises(StoreCorrupted) as ei:
        async with SqliteStore(db):
            pass
    assert "更新版本" in str(ei.value)  # 错误信息说明原因


async def test_corrupt_db_fails_fast_with_recovery_hint(tmp_path):
    db = tmp_path / "broken.db"
    db.write_bytes(b"this is definitely not a sqlite database" * 100)
    with pytest.raises(StoreCorrupted) as ei:
        async with SqliteStore(db):
            pass
    assert "恢复" in str(ei.value)  # 提示恢复路径


async def test_wal_concurrent_read_while_writing(tmp_path):
    """WAL 冒烟：单写者写入时，第二连接并发读不阻塞不报 locked。"""
    db = tmp_path / "wal.db"
    async with SqliteStore(db) as writer:
        row = await writer.create_scan(target_id="http://t/", requested_checks=[])

        async with SqliteStore(db) as reader:

            async def write_many():
                for i in range(20):
                    await writer.append_http_trace(HttpTraceRow(
                        id=f"t{i}", scan_id=row.id, method="GET",
                        url=f"http://t/{i}", status=200, latency_ms=1.0,
                        initiator="probe", finding_id=None,
                        ts=__import__("datetime").datetime.now(
                            __import__("datetime").UTC),
                    ))

            async def read_while_writing():
                for _ in range(10):
                    tv = await reader.get_trace_timeline(row.id)
                    assert tv.scan_id == row.id
                    await asyncio.sleep(0.001)

            await asyncio.gather(write_many(), read_while_writing())
        tv = await writer.get_trace_timeline(row.id)
    assert len(tv.http_traces) == 20
