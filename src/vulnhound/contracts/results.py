"""结果域契约：finding/evidence 全生命周期类型（docs/contracts/01 §2）。"""

from typing import Literal

from pydantic import BaseModel

from vulnhound.contracts.engine import EntryId

Severity = Literal["critical", "high", "medium", "low"]


class Evidence(BaseModel):
    """单条取证：请求/响应片段 + 复现步骤 + http_trace 锚点。"""

    id: str
    request_snippet: str  # 触发请求（脱敏凭据）
    response_snippet: str  # 关键响应片段
    poc_steps: list[str]  # 复现步骤（报告直接用）
    http_trace_ids: list[str]  # ← http_trace 表，完整取证链


class Finding(BaseModel):
    """finding 的全生命周期状态机：candidate →(verify)→ verified →(triage)→ 终态。"""

    id: str
    scan_id: str
    check_id: str
    entry_id: EntryId
    severity: Severity
    cwe: str | None = None
    status: Literal["candidate", "verified", "confirmed", "false_positive", "needs_review"]
    triage_reason: str | None = None  # Triage 判定理由（落库可审计）
    evidence_ids: list[str] = []
