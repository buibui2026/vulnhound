# 数据契约（跨模块传输类型 · 全字段定义）

> 所有定义位于 `src/vulnhound/contracts/`（pydantic v2）。**生产者拥有类型**：类型定义跟随数据的产生方，消费者只 import。跨模块传输只允许使用本文件中的类型。

## 1. 引擎域（生产者：engine）

```python
EntryId = str  # 语义化 id："{scan_id}:e{n}"

class Param(BaseModel):
    name: str
    location: Literal["query", "body", "path", "header", "form"]
    value_type: Literal["string", "number", "file", "unknown"] = "unknown"
    value: str | None = None                   # 表单默认值/隐藏字段（A 线兼容新增）

class Entry(BaseModel):
    """可测入口：一个 URL/表单/上传点/登录口。爬虫产出，全链路用 entry_id 引用。"""
    id: EntryId
    url: str
    method: Literal["GET", "POST", "PUT", "PATCH", "DELETE"]
    params: list[Param] = []
    entry_type: Literal["url", "form", "upload", "login"]
    discovered_from: str | None = None        # 来源 URL（爬取路径）

class SessionInfo(BaseModel):
    """登录会话：Recon 建立后注入所有后续出站。"""
    cookies: dict[str, str]
    headers: dict[str, str]                   # Authorization 等
    established_by: Literal["config", "recon_agent"]

class SiteMap(BaseModel):
    target_id: str
    entries: list[Entry]
    session: SessionInfo | None = None
    stats: dict[str, int] = {}                # pages_crawled / forms_found / …

class BaselineResponse(BaseModel):
    """入口基线：检测/研判对比的参照。"""
    status: int
    elapsed_ms: float
    body_digest: str                          # sha256 前 16 位
    body_snippet: str                         # 截断到 4KB
    headers: dict[str, str] = {}              # 子集（ct/cl/server）
    trace_id: str | None = None               # 门卫落库的 http_trace 行 id（M3 兼容新增，evidence 取证链直连）
    set_cookies: dict[str, str] = {}          # 响应 Set-Cookie 解析（M3 兼容新增，登录会话建立用）

class CandidateFinding(BaseModel):
    """候选：规则命中即产生，允许假阳性。检测器 → 验证器 → triage。"""
    id: str
    check_id: str                             # ← vulndb CheckDef.id
    entry_id: EntryId
    evidence_id: str                          # ← evidence 表
    matched_signal: str                       # 命中信号描述（如"MySQL 报错正则 #3"）
    confidence: Literal["low", "medium", "high"]
    trigger_request: OutboundRequest | None = None   # 命中时的出站请求快照（A 线兼容新增，验证器重放用）
    matched_param: str | None = None          # 命中参数名（A 线兼容新增，差异验证变体注入用）
    trace_ids: list[str] = []                 # 触发请求对应的 http_trace 行（M3 兼容新增）

class Verdict(BaseModel):
    """验证结论：验证器复核候选后的低影响判定。"""
    candidate_id: str
    result: Literal["confirmed", "refuted", "inconclusive"]
    evidence_ids: list[str] = []
    note: str | None = None                   # 如"时间盲注重放 2/2 命中"
```

## 2. 结果域（生产者：engine + agents 共同写入，store 持久化）

```python
Severity = Literal["critical", "high", "medium", "low"]

class Evidence(BaseModel):
    id: str
    request_snippet: str                      # 触发请求（脱敏凭据）
    response_snippet: str                     # 关键响应片段
    poc_steps: list[str]                      # 复现步骤（报告直接用）
    http_trace_ids: list[str]                 # ← http_trace 表，完整取证链

class Finding(BaseModel):
    """finding 的全生命周期状态机：candidate →(verify)→ verified →(triage)→ 终态。"""
    id: str
    scan_id: str
    check_id: str
    entry_id: EntryId
    severity: Severity
    cwe: str | None = None
    status: Literal["candidate", "verified", "confirmed",
                    "false_positive", "needs_review"]
    triage_reason: str | None = None          # Triage 判定理由（落库可审计）
    evidence_ids: list[str] = []
```

## 3. 授权域（生产者：auth）

```python
class Scope(BaseModel):
    exclude_paths: list[str] = []
    max_rate: int = 5                         # req/s，per-target 令牌桶

class AuthorizationRecord(BaseModel):
    target_pattern: str                       # 如 http://localhost:8080/*
    scope: Scope = Scope()
    allowed_check_ids: list[str] | Literal["all"]   # "all" 必须显式写
    expires_at: datetime
    approved_by: str                          # 如 "api:yangkun"
    notes: str | None = None

class ApprovalRequest(BaseModel):
    """AuthGuard → API → 工程师 的审批单（GET /scans/{id}/approval）。"""
    target: str
    scope: Scope
    requested_check_ids: list[str]            # 来自 vulndb 目录
    expires_options: list[int]                # 可选有效期（天）

class ApprovalDecision(BaseModel):
    approved: bool
    approved_check_ids: list[str]             # 可以只批部分检测项
    ttl_days: int = 30

class OutboundRequest(BaseModel):
    """所有出站请求的门卫入参。initiator 用于 trace 归因。"""
    url: str
    method: str
    check_id: str | None = None
    initiator: str                            # "detector:sqli-error" / "tool:http_request" / "mcp:nmap"
    scan_id: str = ""                         # 关联扫描（trace 归因）
    body: str | None = None                   # 请求体（A 线兼容新增；form 编码或 multipart 整体文本）
    content_type: str | None = None           # body 的 Content-Type（A 线兼容新增）
    headers: dict[str, str] = {}              # 请求级附加头（M3 兼容新增；与会话头合并，请求级优先）

class DenyReason(str, Enum):
    UNAUTHORIZED = "unauthorized"             # 未命中清单
    EXPIRED = "expired"
    CHECK_NOT_ALLOWED = "check_not_allowed"   # 检测项不在白名单
    CI_MODE = "ci_mode"                       # CI 模式且未预授权
    RATE_LIMITED = "rate_limited"             # 需等待（附 retry_after_ms）

class GuardDecision(BaseModel):
    allowed: bool
    trace_id: str | None = None               # 先落 http_trace 拿到 id 再放行
    deny_reason: DenyReason | None = None
    retry_after_ms: int | None = None
```

## 4. 工具域（生产者：tools）

```python
class Permission(str, Enum):
    SAFE = "safe"                             # 纯读本地
    NETWORK = "network"                       # 出站，经 AuthGuard
    DESTRUCTIVE = "destructive"               # 目标侧写入，需显式授权

class ToolCtx(BaseModel):
    scan_id: str
    initiator: str                            # agent 角色名（trace 归因）

class ToolError(BaseModel):
    code: Literal["schema", "denied", "timeout", "execution"]
    message: str

class ToolResult(BaseModel):
    ok: bool
    content: str                              # 给 LLM 的文本（JSON 序列化或摘要）
    error: ToolError | None = None
    truncated: bool = False                   # 超长截断保护上下文
    trace_id: str | None = None               # network 工具关联 http_trace
```

## 5. LLM 域（生产者：agents）

```python
class ToolCall(BaseModel):
    id: str
    name: str
    arguments: str                            # JSON 字符串

class LLMMessage(BaseModel):
    role: Literal["system", "user", "assistant", "tool"]
    content: str | None = None
    tool_calls: list[ToolCall] | None = None
    tool_call_id: str | None = None

class Usage(BaseModel):
    prompt_tokens: int
    completion_tokens: int

class LLMResponse(BaseModel):
    content: str | None
    tool_calls: list[ToolCall] | None = None
    finish_reason: Literal["stop", "tool_calls", "length"]
    usage: Usage
```

## 6. 存储行（生产者：store，行类型即契约）

```python
class ScanRow(BaseModel):
    id: str; target_id: str
    state: ScanState                          # 见 02 §7
    phase: ScanPhase | None
    created_at: datetime; updated_at: datetime
    error_ctx: str | None = None              # failed 时保留上下文

class ScanEventRow(BaseModel):
    scan_id: str; from_state: ScanState; to_state: ScanState
    phase: ScanPhase | None; trigger: str; reason: str | None; ts: datetime

class HttpTraceRow(BaseModel):
    id: str; scan_id: str; method: str; url: str
    status: int | None; latency_ms: float | None
    initiator: str; finding_id: str | None; ts: datetime
    # 请求/响应摘要落 evidence 语义由 store 内部处理

class AgentTraceRow(BaseModel):
    id: str; scan_id: str; role: str
    messages_digest: str; tool_calls: list[str]
    tokens_in: int; tokens_out: int; output_digest: str; ts: datetime

AgentEventType = Literal["task_start", "llm_call", "tool_call", "output", "done"]

class AgentEventRow(BaseModel):           # M6：agent_events 表行（结构化执行流）
    id: str; scan_id: str; role: str      # agent_traces 只存摘要，本表存决策/参数/结果明细
    seq: int                              # 同一 scan+role 内递增
    event_type: AgentEventType
    ts: datetime
    payload: dict                         # 形状按 event_type 分形（spec §6）：
                                          #   task_start={task_json}
                                          #   llm_call={turn, tokens_in, tokens_out, decision, message_digest}
                                          #   tool_call={tool_name, permission, args_json, result_json, trace_id}
                                          #   output={output_json, schema_valid}
                                          #   done={total_turns, total_tokens, total_tools}

class PluginRegistration(BaseModel):        # M4：plugin_registrations 表行
    kind: Literal["skill", "mcp"]
    name: str
    spec: dict                              # skill:{source} / mcp:{command:[…]}
    trusted: bool = False                   # 仅 mcp 有意义（挂载信任确认）
    created_at: datetime | None = None      # store 落库时补齐
```

## 7. 漏洞库（生产者：vulndb）

```python
class CheckDef(BaseModel):
    id: str                                   # 唯一；授权清单引用
    name: str
    severity: Severity
    cwe: str | None = None
    applies_to: list[Literal["url", "form", "upload", "login", "query_param", "form_field"]]
    payloads: list[str]                       # 模板可参数化
    detector: str                             # 入口点 "detectors.sqli.ErrorBasedDetector"
    verifier: str
    remediation: str
    references: list[str] = []
```

## 8. 技能域（生产者：skills，消费者：agents；定义于 `contracts/skills.py`）

```python
class SkillMeta(BaseModel):                   # 索引项：仅注入 system prompt
    name: str
    description: str

class SkillContent(BaseModel):                # load_skill 按需加载的全文
    meta: SkillMeta
    body: str                                 # SKILL.md markdown 正文
    references: list[str] = []                # references/ 文件名清单
    scripts: list[str] = []                   # scripts/ 文件名清单（永不自动执行）
```

## 9. 变更纪律

- 字段新增（带默认值）= 兼容变更；删改字段/枚举值 = 破坏性变更，须同步：契约测试、双方实现、本文档。
- 所有枚举用 `Literal` 而非裸 str，类型即文档。
