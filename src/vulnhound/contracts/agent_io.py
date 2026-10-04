"""四角色 I/O 契约（docs/contracts/03-agent-io-schemas.md）。

agent 输出必为结构化 JSON（pydantic 校验）；引擎/编排消费这些类型，
永不解析自由文本。
"""

from typing import Literal

from pydantic import BaseModel, model_validator

from vulnhound.contracts.engine import BaselineResponse, Entry, EntryId
from vulnhound.contracts.results import Finding
from vulnhound.contracts.vulndb import CheckDef

# —— §1 Recon（analyze 阶段）——


class ReconTask(BaseModel):
    scan_id: str
    sitemap_digest: str  # SiteMap 摘要（条目过多时引擎先压缩）
    target_hint: str | None = None


class EntryDecision(BaseModel):
    entry_id: EntryId
    testable: bool
    reason: str  # 判定理由（如"登录后表单，参数 id 数字型"）
    priority: Literal["high", "medium", "low"]


class LoginPlan(BaseModel):
    login_url: str
    credentials_ref: str  # 配置键名，不传明文进 prompt
    verify_selector: str  # 登录成功的页面特征


class ReconOutput(BaseModel):
    decisions: list[EntryDecision]
    login_plan: LoginPlan | None


# —— §3 Triage（triage 阶段）——


class TriageTask(BaseModel):
    scan_id: str
    finding: Finding  # status=verified
    baseline: BaselineResponse  # 同入口基线，供对比
    trace_digest: str  # http_trace 摘要（耗时/状态码序列）
    entry_url: str = ""  # 入口完整 URL（Agent 用 http_request 主动验证时发包目标）
    entry_method: str = "GET"  # 入口请求方法
    entry_params: list[dict] = []  # 入口参数（name/location/value）
    authorized_checks: list[str] = []  # 本次扫描被授权的检测项（Agent 知道自己能测什么）


class TriageOutput(BaseModel):
    finding_id: str
    verdict: Literal["confirmed", "false_positive", "needs_review"]
    reason: str  # 落库可审计


# —— §3.5 Attack（verify 后的 LLM 深挖：反馈驱动自适应 payload）——


class AttackTask(BaseModel):
    """给 Attack Agent 的候选漏洞深挖任务：Agent 看基线与命中信号后
    自行决定补哪些 payload、打几发（预算内），经 http_request 亲证。"""

    scan_id: str
    finding: Finding  # status=verified
    check_id: str
    baseline: BaselineResponse  # 同入口基线，供对比
    matched_signal: str  # 引擎检测器命中的信号（Attack 的起点线索）
    trace_digest: str  # http_trace 摘要（耗时/状态码序列）
    entry_url: str = ""  # 入口完整 URL（Agent 发包目标）
    entry_method: str = "GET"
    entry_params: list[dict] = []  # 入口参数（name/location/value）
    authorized_checks: list[str] = []


class AttackOutput(BaseModel):
    finding_id: str
    exploited: bool  # True=确认可利用 / False=判定误报或不成立
    severity: Literal["critical", "high", "medium", "low"] = "medium"
    rationale: str  # 判定理由（引用响应差异，可审计）
    proof_request: str = ""  # 证明请求（方法+URL+payload 摘要）
    proof_response: str = ""  # 证明响应摘要


# —— §4 Report（report 阶段）——


class ReportTask(BaseModel):
    scan_id: str
    findings: list[Finding]  # confirmed + needs_review
    target_meta: dict[str, str]


class NarrativeSection(BaseModel):
    scope: Literal["overview", "finding"]
    finding_id: str | None = None  # scope=finding 时必填
    text: str  # markdown 段落

    @model_validator(mode="after")
    def _finding_scope_requires_id(self) -> "NarrativeSection":
        if self.scope == "finding" and not self.finding_id:
            raise ValueError("scope=finding 的段落必须带 finding_id")
        return self


class ReportOutput(BaseModel):
    sections: list[NarrativeSection]
