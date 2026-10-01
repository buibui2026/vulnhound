"""内嵌 schema 与迁移：版本号落 PRAGMA user_version，只向前迁移。

- 每个版本一段脚本，逐级应用到 SCHEMA_VERSION；
- 库版本高于当前实现 → StoreCorrupted（来自更新版本的 vulnhound，拒绝运行）；
- 打开时 PRAGMA quick_check 完整性检查 → 损坏即 fail-fast。
"""

import aiosqlite

from vulnhound.contracts.errors import StoreCorrupted

SCHEMA_VERSION = 1

SCHEMA_V1 = """
CREATE TABLE IF NOT EXISTS targets(
  id INTEGER PRIMARY KEY, url TEXT UNIQUE NOT NULL, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS authorizations(
  id INTEGER PRIMARY KEY, target_pattern TEXT NOT NULL, scope_json TEXT NOT NULL,
  allowed_check_ids_json TEXT NOT NULL, expires_at TEXT NOT NULL,
  approved_by TEXT NOT NULL, notes TEXT);
CREATE TABLE IF NOT EXISTS scans(
  id TEXT PRIMARY KEY, target_id TEXT NOT NULL, state TEXT NOT NULL,
  phase TEXT, requested_checks_json TEXT NOT NULL,
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL, error_ctx TEXT);
CREATE TABLE IF NOT EXISTS scan_events(
  id INTEGER PRIMARY KEY AUTOINCREMENT, scan_id TEXT NOT NULL,
  from_state TEXT NOT NULL, to_state TEXT NOT NULL, phase TEXT,
  trigger TEXT NOT NULL, reason TEXT, ts TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS http_trace(
  id TEXT PRIMARY KEY, scan_id TEXT NOT NULL, method TEXT NOT NULL, url TEXT NOT NULL,
  status INTEGER, latency_ms REAL, initiator TEXT NOT NULL,
  finding_id TEXT, ts TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS findings(
  id TEXT PRIMARY KEY, scan_id TEXT NOT NULL, check_id TEXT NOT NULL, entry_id TEXT NOT NULL,
  severity TEXT NOT NULL, cwe TEXT, status TEXT NOT NULL, triage_reason TEXT);
CREATE TABLE IF NOT EXISTS evidence(
  id TEXT PRIMARY KEY, finding_id TEXT NOT NULL, request_snippet TEXT,
  response_snippet TEXT, poc_steps_json TEXT, http_trace_ids_json TEXT);
CREATE TABLE IF NOT EXISTS agent_traces(
  id TEXT PRIMARY KEY, scan_id TEXT NOT NULL, role TEXT NOT NULL,
  messages_digest TEXT, tool_calls_json TEXT, tokens_in INTEGER, tokens_out INTEGER,
  output_digest TEXT, ts TEXT NOT NULL);
"""


async def migrate(db: aiosqlite.Connection, db_path: object) -> None:
    """把库迁到 SCHEMA_VERSION。任何损坏迹象抛 StoreCorrupted（fail-fast）。

    quick_check 对小库足够快（M1 量级毫秒级）；未来库增大可降频为按需检查。
    """
    version_rows = list(await db.execute_fetchall("PRAGMA user_version"))
    version = version_rows[0][0]
    if version > SCHEMA_VERSION:
        raise StoreCorrupted(
            f"库 schema 版本 {version} 高于当前实现的 {SCHEMA_VERSION}"
            "（来自更新版本的 vulnhound），拒绝运行以免降级损坏数据"
        )
    check_rows = list(await db.execute_fetchall("PRAGMA quick_check"))
    if check_rows[0][0] != "ok":
        raise StoreCorrupted(
            f"库完整性检查失败: {check_rows[0][0]}；恢复路径：停止写入，备份 {db_path} 后重建"
        )
    if version < SCHEMA_VERSION:
        # 逐级向前：v0（或未记版本的 M0 旧库）→ v1；CREATE IF NOT EXISTS 对旧库无副作用
        await db.executescript(SCHEMA_V1)
        await db.execute(f"PRAGMA user_version={SCHEMA_VERSION}")
