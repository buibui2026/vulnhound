"""SQL 注入两检测器：报错型（方言正则集）与时间盲注（延时对比基线）。"""

import re

from vulnhound.contracts.engine import BaselineResponse, CandidateFinding, Entry
from vulnhound.contracts.protocols import EngineCtx
from vulnhound.engine.detectors.base import BaseDetector
from vulnhound.engine.httpbuild import inject_for_entry, injectable_params

# 各数据库方言的报错特征（验证器复用；索引即 matched_signal 中的编号）
SQL_ERROR_SIGNATURES: list[tuple[str, re.Pattern[str]]] = [
    ("MySQL", re.compile(
        r"you have an error in your sql syntax|check the manual that corresponds to your mysql"
        r"|warning.{0,60}mysql_[a-z_]+\(|mysqlexception|com\.mysql\.jdbc", re.IGNORECASE)),
    ("PostgreSQL", re.compile(
        r"ERROR:\s+syntax error at or near|pg_query\(|PG::SyntaxError|PSQLException"
        r"|valid SQL syntax", re.IGNORECASE)),
    ("SQLite", re.compile(
        r"SQLITE_ERROR|unrecognized token|sqlite3?\.OperationalError|SQLiteException"
        r"|database is locked|SQLite/JDBCDriver", re.IGNORECASE)),
    ("MSSQL", re.compile(
        r"Microsoft OLE DB Provider for SQL Server|Unclosed quotation mark after the character"
        r"|ODBC SQL Server Driver|incorrect syntax near", re.IGNORECASE)),
    ("Oracle", re.compile(r"ORA-\d{4,5}|oracle\.jdbc", re.IGNORECASE)),
]


def match_sql_error(body: str) -> tuple[str, str] | None:
    """返回 (方言, 命中片段)；未命中返回 None。"""
    for name, pattern in SQL_ERROR_SIGNATURES:
        m = pattern.search(body)
        if m:
            return name, m.group(0)
    return None


class ErrorBasedDetector(BaseDetector):
    """每个可注入参数 × 每个 payload：响应命中任一方言报错正则即候选（每参数首个命中即止）。"""

    async def detect(
        self, entry: Entry, baseline: BaselineResponse, ctx: EngineCtx
    ) -> list[CandidateFinding]:
        findings: list[CandidateFinding] = []
        for param in injectable_params(entry, self.check.applies_to):
            for payload in self.check.payloads:
                req = inject_for_entry(ctx, entry, param, payload)
                resp = await self.fire(ctx, req)
                if resp is None:
                    continue
                hit = match_sql_error(resp.body_snippet)
                if hit is not None:
                    findings.append(self.candidate(
                        ctx, entry, param=param.name, payload=payload, request=req,
                        signal=f"{hit[0]} 报错正则命中: {hit[1][:60]}", confidence="high", resp=resp,
                    ))
                    break  # 同参数命中即止（低影响：少发请求）
        return findings


_DELAY_MARGIN_S = 4.0  # payload 延时 5s，留 1s 网络抖动余量


class TimeBasedDetector(BaseDetector):
    """SLEEP 类 payload：响应延时显著超过基线（≥4s）即候选；重放多数决在验证器。"""

    async def detect(
        self, entry: Entry, baseline: BaselineResponse, ctx: EngineCtx
    ) -> list[CandidateFinding]:
        findings: list[CandidateFinding] = []
        for param in injectable_params(entry, self.check.applies_to):
            for payload in self.check.payloads:
                req = inject_for_entry(ctx, entry, param, payload)
                resp = await self.fire(ctx, req)
                if resp is None:
                    continue
                delta_s = (resp.elapsed_ms - baseline.elapsed_ms) / 1000
                if delta_s >= _DELAY_MARGIN_S:
                    findings.append(self.candidate(
                        ctx, entry, param=param.name, payload=payload, request=req,
                        signal=(f"延时 {resp.elapsed_ms / 1000:.1f}s"
                                f"（基线 {baseline.elapsed_ms / 1000:.1f}s，Δ{delta_s:.1f}s）"),
                        confidence="medium", resp=resp,
                    ))
                    break
        return findings
