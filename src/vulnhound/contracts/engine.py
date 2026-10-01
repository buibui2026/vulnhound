"""引擎域契约：爬虫产出的可测入口与其基线（docs/contracts/01 §1）。"""

from typing import Literal

from pydantic import BaseModel

from vulnhound.contracts.authz import OutboundRequest

EntryId = str  # 语义化 id："{scan_id}:e{n}"


class Param(BaseModel):
    name: str
    location: Literal["query", "body", "path", "header", "form"]
    value_type: Literal["string", "number", "file", "unknown"] = "unknown"
    value: str | None = None  # 表单默认值/隐藏字段（csrf token 等），验证器如实重放用


class Entry(BaseModel):
    """可测入口：一个 URL/表单/上传点/登录口。爬虫产出，全链路用 entry_id 引用。"""

    id: EntryId
    url: str
    method: Literal["GET", "POST", "PUT", "PATCH", "DELETE"]
    params: list[Param] = []
    entry_type: Literal["url", "form", "upload", "login"]
    discovered_from: str | None = None  # 来源 URL（爬取路径）


class SessionInfo(BaseModel):
    """登录会话：Recon 建立后注入所有后续出站。"""

    cookies: dict[str, str]
    headers: dict[str, str]  # Authorization 等
    established_by: Literal["config", "recon_agent"]


class SiteMap(BaseModel):
    target_id: str
    entries: list[Entry]
    session: SessionInfo | None = None
    stats: dict[str, int] = {}  # pages_crawled / forms_found / …


class BaselineResponse(BaseModel):
    """入口基线：检测/研判对比的参照。"""

    status: int
    elapsed_ms: float
    body_digest: str  # sha256 前 16 位
    body_snippet: str  # 截断到 4KB
    headers: dict[str, str] = {}  # 子集（ct/cl/server）
    # —— M3 兼容新增（默认值=兼容变更 §8）——
    trace_id: str | None = None  # 门卫落库的 http_trace 行 id（evidence 取证链直连）
    set_cookies: dict[str, str] = {}  # 响应 Set-Cookie 解析（登录会话建立用）


class CandidateFinding(BaseModel):
    """候选：规则命中即产生，允许假阳性。检测器 → 验证器 → triage。"""

    id: str
    check_id: str  # ← vulndb CheckDef.id
    entry_id: EntryId
    evidence_id: str  # ← evidence 表
    matched_signal: str  # 命中信号描述（如"MySQL 报错正则 #3"）
    confidence: Literal["low", "medium", "high"]
    # —— A 线兼容新增（默认 None）：验证器重放/取证所需的触发上下文 ——
    trigger_request: OutboundRequest | None = None  # 命中时的出站请求原样快照
    matched_param: str | None = None  # 命中参数名（差异验证变体注入用）
    # —— M3 兼容新增：触发请求对应的 http_trace 行（evidence.http_trace_ids 直连）——
    trace_ids: list[str] = []


class Verdict(BaseModel):
    """验证结论：验证器复核候选后的低影响判定。"""

    candidate_id: str
    result: Literal["confirmed", "refuted", "inconclusive"]
    evidence_ids: list[str] = []
    note: str | None = None  # 如"时间盲注重放 2/2 命中"
