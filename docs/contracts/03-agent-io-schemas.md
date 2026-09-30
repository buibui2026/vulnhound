# Agent 角色 I/O 契约（四角色的输入与输出 JSON schema）

> agent 的输出是**结构化 JSON**（system prompt 强制 schema，pydantic 校验，失败带错误反馈重试 1 次后降级）。引擎/编排代码消费这些类型，**永不解析自由文本**。定义于 `src/vulnhound/contracts/agent_io.py`。

## §1 Recon Agent（analyze 阶段）

```python
class ReconTask(BaseModel):                 # orchestrator → agent
    scan_id: str
    sitemap_digest: str                     # SiteMap 摘要（条目过多时引擎先压缩）
    target_hint: str | None = None

class EntryDecision(BaseModel):
    entry_id: EntryId
    testable: bool
    reason: str                             # 判定理由（如"登录后表单，参数 id 数字型"）
    priority: Literal["high", "medium", "low"]

class LoginPlan(BaseModel):
    login_url: str
    credentials_ref: str                    # 配置键名，不传明文进 prompt
    verify_selector: str                    # 登录成功的页面特征

class ReconOutput(BaseModel):
    decisions: list[EntryDecision]
    login_plan: LoginPlan | None
```

**降级**（LLM 不可用）：`decisions=[]` + 全部入口按引擎默认规则（form/upload 高优、url 中优）标记 testable；`login_plan` 来自配置。

## §2 Attack Agent（detect 阶段按需增强，可选）

```python
class AttackTask(BaseModel):
    entry: Entry
    baseline: BaselineResponse
    check: CheckDef                         # 含 payload 集

class AttackOutput(BaseModel):
    entry_id: EntryId
    check_id: str
    payloads: list[str]                     # 定制 payload（仍经 ctx.send 发送）
    rationale: str
```

**降级**：不启用（直接用 CheckDef.payloads）。

## §3 Triage Agent（triage 阶段）

```python
class TriageTask(BaseModel):
    scan_id: str
    finding: Finding                        # status=verified
    baseline: BaselineResponse              # 同入口基线，供对比
    trace_digest: str                       # http_trace 摘要（耗时/状态码序列）

class TriageOutput(BaseModel):
    finding_id: str
    verdict: Literal["confirmed", "false_positive", "needs_review"]
    reason: str                             # 落库可审计（如"响应与基线仅长度差，疑 WAF 拦截页"）
```

**降级**：全部 `needs_review`，reason="LLM 降级"。

## §4 Report Agent（report 阶段）

```python
class ReportTask(BaseModel):
    scan_id: str
    findings: list[Finding]                 # confirmed + needs_review
    target_meta: dict[str, str]

class NarrativeSection(BaseModel):
    scope: Literal["overview", "finding"]
    finding_id: str | None                  # scope=finding 时必填
    text: str                               # markdown 段落

class ReportOutput(BaseModel):
    sections: list[NarrativeSection]
```

**降级**：`sections=[]`，report 模块回退纯模板并标注"本段无 AI 叙事"。

---

## 运行时契约（AgentSession 对四角色统一保证）

| 保证 | 机制 |
|---|---|
| 输出必过 schema | pydantic 校验；失败把错误信息回填 LLM 重试 1 次，仍失败走降级 |
| 预算熔断 | max_turns / max_tokens（角色级配置），超限降级不抛异常 |
| 行为可审计 | 每次 LLM 调用落 agent_traces（消息摘要/工具调用序列/token） |
| 出站受控 | 角色只能通过工具白名单内的 Tool 出站，Tool 经 GateKeeper |
| 会话隔离 | AgentSession 按 scan 隔离，上下文截断保 system + 工具结果摘要 |
| 挂载可配 | 角色定义 = system prompt + 工具白名单 + 强制 skills + 预算（`.vh/agents.yaml` 可覆写） |

角色定义本身也是契约（`agents/roles/*.yaml`），改角色不改 runtime 代码。
