"""SqliteStore：Store 协议的 SQLite 实现（WAL、单连接、写锁串行）。

不变量 B 落点：transition_scan 在同一事务内完成
读当前状态 → next_state 判定（非法即回滚，零写入残留）→ UPDATE scans → INSERT scan_events。
"""

import asyncio
import json
import sqlite3
import uuid
from datetime import UTC, datetime
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Self

import aiosqlite

from vulnhound.contracts.authz import (
    ApprovalRequest,
    AuthorizationRecord,
    Scope,
)
from vulnhound.contracts.errors import ScanNotFound, StoreCorrupted
from vulnhound.contracts.results import Evidence, Finding
from vulnhound.contracts.rows import (
    AgentEventRow,
    AgentEventType,
    AgentTraceRow,
    HttpTraceRow,
    PluginRegistration,
    ScanEventRow,
    ScanRow,
)
from vulnhound.contracts.service_io import FindingChain, TraceView
from vulnhound.contracts.state import ScanEvent, ScanPhase, ScanState, next_state
from vulnhound.store.migrations import migrate


def _now() -> str:
    return datetime.now(UTC).isoformat()


def _new_id() -> str:
    return uuid.uuid4().hex[:12]


def _dt(iso: str | None) -> datetime:
    return datetime.fromisoformat(iso) if iso else datetime.now(UTC)


def _parse_record(row: aiosqlite.Row) -> AuthorizationRecord:
    allowed = json.loads(row["allowed_check_ids_json"])
    return AuthorizationRecord(
        target_pattern=row["target_pattern"],
        scope=Scope.model_validate_json(row["scope_json"]),
        allowed_check_ids=allowed,
        expires_at=row["expires_at"],
        approved_by=row["approved_by"],
        notes=row["notes"],
    )


def _http_trace_row(r: aiosqlite.Row) -> HttpTraceRow:
    return HttpTraceRow(
        id=r["id"], scan_id=r["scan_id"], method=r["method"], url=r["url"],
        status=r["status"], latency_ms=r["latency_ms"], initiator=r["initiator"],
        body=r["body"] if "body" in r.keys() else None,
        finding_id=r["finding_id"], ts=_dt(r["ts"]),
    )


def _scan_row(row: aiosqlite.Row) -> ScanRow:
    return ScanRow(
        id=row["id"],
        target_id=row["target_id"],
        state=row["state"],
        phase=row["phase"],
        created_at=row["created_at"],
        updated_at=row["updated_at"],
        error_ctx=row["error_ctx"],
        requested_checks=json.loads(row["requested_checks_json"] or "[]"),
        agent_gate=bool(row["agent_gate"]) if "agent_gate" in row.keys() else False,
    )


class SqliteStore:
    """Store 协议实现。async context manager；所有写经 asyncio.Lock 串行。"""

    def __init__(self, db_path: str | Path):
        self._db_path = Path(db_path)
        self._db: aiosqlite.Connection | None = None
        self._write_lock = asyncio.Lock()

    # —— lifecycle ——
    async def __aenter__(self) -> Self:
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        db: aiosqlite.Connection | None = None
        try:
            db = await aiosqlite.connect(self._db_path, isolation_level=None)
            db.row_factory = aiosqlite.Row
            await db.execute("PRAGMA journal_mode=WAL")
            await db.execute("PRAGMA foreign_keys=ON")
            await migrate(db, self._db_path)
        except sqlite3.DatabaseError as e:
            await self._close(db)
            raise StoreCorrupted(
                f"存储库无法打开（{e}）；恢复路径：确认 {self._db_path} 是本工具创建的库，"
                "损坏时备份或删除后重试"
            ) from e
        except BaseException:
            # 不留泄漏连接：aiosqlite 工作线程非 daemon，泄漏即进程挂死
            await self._close(db)
            raise
        self._db = db
        return self

    @staticmethod
    async def _close(db: aiosqlite.Connection | None) -> None:
        if db is not None:
            try:
                await db.close()
            except sqlite3.Error:
                pass  # 关闭失败只能放弃：连接线程随进程退出

    async def __aexit__(self, *exc) -> None:
        if self._db is not None:
            await self._db.close()
            self._db = None

    @property
    def db(self) -> aiosqlite.Connection:
        if self._db is None:
            raise RuntimeError("SqliteStore 未打开（需 async with）")
        return self._db

    # —— scans ——
    async def create_scan(self, target_id: str, requested_checks: list[str],
                          *, agent_gate: bool = False) -> ScanRow:
        scan_id = _new_id()
        ts = _now()
        async with self._write_lock:
            await self.db.execute(
                "INSERT OR IGNORE INTO targets(url, created_at) VALUES(?, ?)",
                (target_id, ts),
            )
            await self.db.execute(
                "INSERT INTO scans(id, target_id, state, phase, requested_checks_json,"
                " created_at, updated_at, agent_gate) VALUES(?,?,?,?,?,?,?,?)",
                (scan_id, target_id, ScanState.CREATED.value, None,
                 json.dumps(requested_checks), ts, ts, int(agent_gate)),
            )
        return ScanRow(id=scan_id, target_id=target_id, state=ScanState.CREATED,
                       phase=None, created_at=_dt(ts), updated_at=_dt(ts),
                       requested_checks=requested_checks, agent_gate=agent_gate)

    async def transition_scan(
        self,
        scan_id: str,
        event: ScanEvent,
        *,
        trigger: str,
        reason: str | None = None,
        phase: ScanPhase | None = None,
    ) -> ScanRow:
        async with self._write_lock:
            try:
                await self.db.execute("BEGIN IMMEDIATE")
                cur = list(await self.db.execute_fetchall(
                    "SELECT * FROM scans WHERE id=?", (scan_id,)
                ))
                if not cur:
                    raise ScanNotFound(scan_id)  # except 统一 ROLLBACK
                row = cur[0]
                current = ScanState(row["state"])
                target = next_state(current, event)  # 非法组合抛 IllegalTransition
                cur_phase = ScanPhase(row["phase"]) if row["phase"] else None
                new_phase = phase if phase is not None else cur_phase
                ts = _now()
                await self.db.execute(
                    "UPDATE scans SET state=?, phase=?, updated_at=? WHERE id=?",
                    (target.value, new_phase.value if new_phase else None, ts, scan_id),
                )
                await self.db.execute(
                    "INSERT INTO scan_events(scan_id, from_state, to_state, phase,"
                    " trigger, reason, ts) VALUES(?,?,?,?,?,?,?)",
                    (scan_id, current.value, target.value,
                     new_phase.value if new_phase else None,
                     trigger, reason, ts),
                )
                await self.db.execute("COMMIT")
            except Exception:
                if self.db.in_transaction:
                    await self.db.execute("ROLLBACK")
                raise
        return _scan_row(row).model_copy(
            update={"state": target, "phase": new_phase, "updated_at": _dt(ts)}
        )

    async def get_scan(self, scan_id: str) -> ScanRow:
        rows = list(await self.db.execute_fetchall("SELECT * FROM scans WHERE id=?", (scan_id,)))
        if not rows:
            raise ScanNotFound(scan_id)
        return _scan_row(rows[0])

    async def save_approval_request(self, scan_id: str, req: ApprovalRequest) -> None:
        async with self._write_lock:
            await self.db.execute(
                "UPDATE scans SET approval_json=?, updated_at=? WHERE id=?",
                (req.model_dump_json(), _now(), scan_id),
            )

    async def get_approval_request(self, scan_id: str) -> ApprovalRequest:
        rows = list(await self.db.execute_fetchall(
            "SELECT approval_json FROM scans WHERE id=?", (scan_id,)))
        if not rows or not rows[0]["approval_json"]:
            raise ScanNotFound(scan_id)
        return ApprovalRequest.model_validate_json(rows[0]["approval_json"])

    async def fail_scan(self, scan_id: str, error_ctx: str) -> ScanRow:
        async with self._write_lock:
            try:
                await self.db.execute("BEGIN IMMEDIATE")
                rows = list(await self.db.execute_fetchall(
                    "SELECT * FROM scans WHERE id=?", (scan_id,)))
                if not rows:
                    raise ScanNotFound(scan_id)
                row = rows[0]
                current = ScanState(row["state"])
                target = next_state(current, ScanEvent.FAIL)
                ts = _now()
                await self.db.execute(
                    "UPDATE scans SET state=?, updated_at=?, error_ctx=? WHERE id=?",
                    (target.value, ts, error_ctx, scan_id),
                )
                await self.db.execute(
                    "INSERT INTO scan_events(scan_id, from_state, to_state, phase,"
                    " trigger, reason, ts) VALUES(?,?,?,?,?,?,?)",
                    (scan_id, current.value, target.value, row["phase"],
                     "runner", error_ctx, ts),
                )
                await self.db.execute("COMMIT")
            except Exception:
                if self.db.in_transaction:
                    await self.db.execute("ROLLBACK")
                raise
        return _scan_row(row).model_copy(
            update={"state": target, "updated_at": _dt(ts), "error_ctx": error_ctx}
        )

    async def latest_panel_probes(self, limit: int = 200) -> list[HttpTraceRow]:
        """最近的 panel:probe 连通性留痕（时间倒序）；targets 派生连接态用。"""
        rows = await self.db.execute_fetchall(
            "SELECT id, scan_id, method, url, status, latency_ms, initiator,"
            " finding_id, ts FROM http_trace WHERE initiator='panel:probe'"
            " ORDER BY ts DESC LIMIT ?", (limit,))
        return [HttpTraceRow(
            id=r["id"], scan_id=r["scan_id"], method=r["method"], url=r["url"],
            status=r["status"], latency_ms=r["latency_ms"],
            initiator=r["initiator"], finding_id=r["finding_id"], ts=_dt(r["ts"]),
        ) for r in rows]

    async def delete_scan(self, scan_id: str) -> None:
        """删除扫描及其全部衍生物（级联）：事件/HTTP trace/findings/
        evidence/agent trace/agent events。行不存在静默（幂等）。"""
        async with self._write_lock:
            await self.db.execute("DELETE FROM scan_events WHERE scan_id=?",
                                  (scan_id,))
            await self.db.execute("DELETE FROM http_trace WHERE scan_id=?",
                                  (scan_id,))
            await self.db.execute(
                "DELETE FROM evidence WHERE finding_id LIKE ?", (scan_id + ":%",))
            await self.db.execute("DELETE FROM findings WHERE scan_id=?",
                                  (scan_id,))
            await self.db.execute("DELETE FROM agent_traces WHERE scan_id=?",
                                  (scan_id,))
            await self.db.execute("DELETE FROM agent_events WHERE scan_id=?",
                                  (scan_id,))
            await self.db.execute("DELETE FROM scans WHERE id=?", (scan_id,))
            await self.db.commit()

    async def list_scans(self, states: list[ScanState] | None = None) -> list[ScanRow]:
        if states:
            marks = ",".join("?" * len(states))
            rows = await self.db.execute_fetchall(
                f"SELECT * FROM scans WHERE state IN ({marks}) ORDER BY created_at",
                tuple(s.value for s in states),
            )
        else:
            rows = await self.db.execute_fetchall("SELECT * FROM scans ORDER BY created_at")
        return [_scan_row(r) for r in rows]

    # —— authorizations（D1）——
    async def save_authorization(self, rec: AuthorizationRecord) -> None:
        allowed = "all" if rec.allowed_check_ids == "all" else rec.allowed_check_ids
        async with self._write_lock:
            await self.db.execute(
                "INSERT INTO authorizations(target_pattern, scope_json,"
                " allowed_check_ids_json, expires_at, approved_by, notes)"
                " VALUES(?,?,?,?,?,?)",
                (rec.target_pattern, rec.scope.model_dump_json(),
                 json.dumps(allowed), rec.expires_at.isoformat(),
                 rec.approved_by, rec.notes),
            )

    async def match_authorizations(self, url: str) -> list[AuthorizationRecord]:
        rows = await self.db.execute_fetchall(
            "SELECT * FROM authorizations ORDER BY id DESC"
        )
        return [_parse_record(r) for r in rows if fnmatchcase(url, r["target_pattern"])]

    async def list_authorizations(self) -> list[AuthorizationRecord]:
        rows = await self.db.execute_fetchall(
            "SELECT * FROM authorizations ORDER BY id DESC"
        )
        return [_parse_record(r) for r in rows]

    async def revoke_authorization(self, target_pattern: str) -> None:
        async with self._write_lock:
            await self.db.execute(
                "DELETE FROM authorizations WHERE target_pattern=?", (target_pattern,)
            )

    # —— 插件注册（M4）——
    async def save_plugin_registration(self, reg: PluginRegistration) -> None:
        ts = reg.created_at or datetime.now(UTC)
        async with self._write_lock:
            await self.db.execute(
                "INSERT INTO plugin_registrations(kind, name, spec_json, trusted,"
                " created_at) VALUES(?,?,?,?,?)"
                " ON CONFLICT(kind, name) DO UPDATE SET spec_json=excluded.spec_json,"
                " trusted=excluded.trusted",
                (reg.kind, reg.name, json.dumps(reg.spec), int(reg.trusted),
                 ts.isoformat()),
            )

    async def list_plugin_registrations(self, kind: str) -> list[PluginRegistration]:
        rows = await self.db.execute_fetchall(
            "SELECT * FROM plugin_registrations WHERE kind=? ORDER BY name", (kind,)
        )
        return [
            PluginRegistration(
                kind=r["kind"], name=r["name"], spec=json.loads(r["spec_json"]),
                trusted=bool(r["trusted"]), created_at=_dt(r["created_at"]),
            )
            for r in rows
        ]

    async def remove_plugin_registration(self, kind: str, name: str) -> None:
        async with self._write_lock:
            await self.db.execute(
                "DELETE FROM plugin_registrations WHERE kind=? AND name=?", (kind, name)
            )

    # —— trace（D2）——
    async def append_http_trace(self, row: HttpTraceRow) -> str:
        trace_id = row.id or _new_id()
        async with self._write_lock:
            await self.db.execute(
                "INSERT INTO http_trace(id, scan_id, method, url, status, latency_ms,"
                " initiator, body, finding_id, ts) VALUES(?,?,?,?,?,?,?,?,?,?)",
                (trace_id, row.scan_id, row.method, row.url, row.status,
                 row.latency_ms, row.initiator, row.body, row.finding_id,
                 row.ts.isoformat() if row.ts else _now()),
            )
        return trace_id

    async def update_http_trace(
        self, trace_id: str, *, status: int | None, latency_ms: float | None
    ) -> None:
        async with self._write_lock:
            await self.db.execute(
                "UPDATE http_trace SET status=?, latency_ms=? WHERE id=?",
                (status, latency_ms, trace_id),
            )

    async def append_agent_trace(self, row: AgentTraceRow) -> None:
        async with self._write_lock:
            await self.db.execute(
                "INSERT INTO agent_traces(id, scan_id, role, messages_digest,"
                " tool_calls_json, tokens_in, tokens_out, output_digest, ts)"
                " VALUES(?,?,?,?,?,?,?,?,?)",
                (row.id or _new_id(), row.scan_id, row.role, row.messages_digest,
                 json.dumps(row.tool_calls), row.tokens_in, row.tokens_out,
                 row.output_digest, row.ts.isoformat()),
            )

    # —— agent 执行流事件（M6 §6：结构化明细，agent_traces 只存摘要）——
    async def append_agent_event(
        self, scan_id: str, role: str, seq: int,
        event_type: AgentEventType, payload: dict,
    ) -> None:
        async with self._write_lock:
            await self.db.execute(
                "INSERT INTO agent_events(id, scan_id, role, seq, event_type, ts,"
                " payload_json) VALUES(?,?,?,?,?,?,?)",
                (_new_id(), scan_id, role, seq, event_type, _now(),
                 json.dumps(payload, ensure_ascii=False)),
            )

    async def get_agent_events(
        self, scan_id: str, role: str | None = None
    ) -> list[AgentEventRow]:
        if role is not None:
            rows = await self.db.execute_fetchall(
                "SELECT * FROM agent_events WHERE scan_id=? AND role=?"
                " ORDER BY seq, id", (scan_id, role),
            )
        else:
            rows = await self.db.execute_fetchall(
                "SELECT * FROM agent_events WHERE scan_id=? ORDER BY role, seq, id",
                (scan_id,),
            )
        return [
            AgentEventRow(
                id=r["id"], scan_id=r["scan_id"], role=r["role"], seq=r["seq"],
                event_type=r["event_type"], ts=_dt(r["ts"]),
                payload=json.loads(r["payload_json"]),
            )
            for r in rows
        ]

    # —— 查询视图 ——
    async def get_trace_timeline(
        self, scan_id: str, finding_id: str | None = None
    ) -> TraceView:
        events = [
            ScanEventRow(
                scan_id=r["scan_id"], from_state=r["from_state"], to_state=r["to_state"],
                phase=r["phase"], trigger=r["trigger"], reason=r["reason"], ts=r["ts"],
            )
            for r in await self.db.execute_fetchall(
                "SELECT * FROM scan_events WHERE scan_id=? ORDER BY ts, id", (scan_id,)
            )
        ]
        if finding_id:
            traces = await self.db.execute_fetchall(
                "SELECT * FROM http_trace WHERE scan_id=? AND finding_id=? ORDER BY ts, id",
                (scan_id, finding_id),
            )
        else:
            traces = await self.db.execute_fetchall(
                "SELECT * FROM http_trace WHERE scan_id=? ORDER BY ts, id", (scan_id,)
            )
        http_traces = [_http_trace_row(r) for r in traces]
        agent_traces = [
            AgentTraceRow(
                id=r["id"], scan_id=r["scan_id"], role=r["role"],
                messages_digest=r["messages_digest"] or "",
                tool_calls=json.loads(r["tool_calls_json"] or "[]"),
                tokens_in=r["tokens_in"] or 0, tokens_out=r["tokens_out"] or 0,
                output_digest=r["output_digest"] or "", ts=r["ts"],
            )
            for r in await self.db.execute_fetchall(
                "SELECT * FROM agent_traces WHERE scan_id=? ORDER BY ts, id", (scan_id,)
            )
        ]
        return TraceView(scan_id=scan_id, events=events, http_traces=http_traces,
                         agent_traces=agent_traces)

    # —— finding / 证据（M0 最小实现：单表读写，M1 扩展关联）——
    async def save_evidence(self, finding_id: str, ev: Evidence) -> str:
        ev_id = ev.id or _new_id()
        async with self._write_lock:
            # INSERT OR REPLACE：复测重跑 detect/verify 时同 id 证据行幂等覆盖
            await self.db.execute(
                "INSERT OR REPLACE INTO evidence(id, finding_id, request_snippet,"
                " response_snippet, poc_steps_json, http_trace_ids_json)"
                " VALUES(?,?,?,?,?,?)",
                (ev_id, finding_id, ev.request_snippet, ev.response_snippet,
                 json.dumps(ev.poc_steps), json.dumps(ev.http_trace_ids)),
            )
        return ev_id

    async def upsert_finding(self, f: Finding) -> None:
        async with self._write_lock:
            await self.db.execute(
                "INSERT INTO findings(id, scan_id, check_id, entry_id, severity, cwe,"
                " status, triage_reason) VALUES(?,?,?,?,?,?,?,?)"
                " ON CONFLICT(id) DO UPDATE SET status=excluded.status,"
                " triage_reason=excluded.triage_reason, severity=excluded.severity",
                (f.id, f.scan_id, f.check_id, f.entry_id, f.severity, f.cwe,
                 f.status, f.triage_reason),
            )

    async def get_findings(
        self, scan_id: str, statuses: list[str] | None = None
    ) -> list[Finding]:
        if statuses:
            marks = ",".join("?" * len(statuses))
            rows = await self.db.execute_fetchall(
                f"SELECT * FROM findings WHERE scan_id=? AND status IN ({marks})",
                (scan_id, *statuses),
            )
        else:
            rows = await self.db.execute_fetchall(
                "SELECT * FROM findings WHERE scan_id=?", (scan_id,)
            )
        return [
            Finding(
                id=r["id"], scan_id=r["scan_id"], check_id=r["check_id"],
                entry_id=r["entry_id"], severity=r["severity"], cwe=r["cwe"],
                status=r["status"], triage_reason=r["triage_reason"],
            )
            for r in rows
        ]

    async def get_finding_chain(self, finding_id: str) -> FindingChain:
        rows = list(await self.db.execute_fetchall(
            "SELECT * FROM findings WHERE id=?", (finding_id,)
        ))
        if not rows:
            raise ScanNotFound(finding_id)
        f = rows[0]
        finding = Finding(
            id=f["id"], scan_id=f["scan_id"], check_id=f["check_id"],
            entry_id=f["entry_id"], severity=f["severity"], cwe=f["cwe"],
            status=f["status"], triage_reason=f["triage_reason"],
        )
        evid_rows = await self.db.execute_fetchall(
            "SELECT * FROM evidence WHERE finding_id=?", (finding_id,)
        )
        evidence = [
            Evidence(
                id=r["id"],
                request_snippet=r["request_snippet"] or "",
                response_snippet=r["response_snippet"] or "",
                poc_steps=json.loads(r["poc_steps_json"] or "[]"),
                http_trace_ids=json.loads(r["http_trace_ids_json"] or "[]"),
            )
            for r in evid_rows
        ]
        trace_ids = {tid for ev in evidence for tid in ev.http_trace_ids}
        http_traces: list[HttpTraceRow] = []
        for tid in trace_ids:
            trs = list(await self.db.execute_fetchall(
                "SELECT * FROM http_trace WHERE id=?", (tid,)
            ))
            for r in trs:
                http_traces.append(HttpTraceRow(
                    id=r["id"], scan_id=r["scan_id"], method=r["method"], url=r["url"],
                    status=r["status"], latency_ms=r["latency_ms"],
                    initiator=r["initiator"], finding_id=r["finding_id"], ts=_dt(r["ts"]),
                ))
        return FindingChain(finding=finding, evidence=evidence,
                            http_traces=http_traces, triage=finding.triage_reason)
