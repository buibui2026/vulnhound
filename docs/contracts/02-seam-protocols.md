# 接缝协议（六个接缝 + 状态机的完整签名）

> 定义于 `src/vulnhound/contracts/protocols.py`（`typing.Protocol`，结构化类型——实现方不需要继承任何基类，长成这样就算实现）。每个接缝配一份共享契约测试（`tests/contracts/`）。

## §1 检测器接缝（engine ↔ vulndb）

```python
GateSender = Callable[[OutboundRequest], Awaitable[BaselineResponse]]
# 唯一出站函数类型（包装 GateKeeper，自动限速+trace）

class EngineCtx(BaseModel):
    """检测器运行上下文：检测器只能通过它出站，不能自建 HTTP 客户端。"""
    scan_id: str
    check: CheckDef                          # 本检测器绑定的漏洞定义
    session: SessionInfo | None = None       # 登录会话
    send: GateSender                         # 唯一出站函数（包装 GateKeeper，自动限速+trace）

class Detector(Protocol):
    """一个 vulndb check 的检测逻辑。实现规则：
    - 只经 ctx.send 出站；无 I/O 全局状态；
    - 纯函数语义：同输入同输出（可重复、可测试）；
    - 异常 = 检测器自身缺陷，由编排层熔断，不产生 finding。"""
    check_id: str
    async def detect(
        self, entry: Entry, baseline: BaselineResponse, ctx: EngineCtx
    ) -> list[CandidateFinding]: ...
```

**错误语义**：网络失败由 `ctx.send` 内部重试后抛 `OutboundError`（编排层熔断该检测器）；检测器永不吞掉证据——每条候选必须带 `evidence_id`。

## §2 验证器接缝（engine 内独立层）

```python
class Verifier(Protocol):
    """低影响 POC 复核。约束：无害 canary、最小延时、能清理则清理；
    时间型判定必须重放 ≥2 次多数决（抗抖动写进契约测试）。"""
    async def verify(self, candidate: CandidateFinding,
                     ctx: EngineCtx) -> Verdict: ...
```

## §3 工具接缝（agents ↔ tools；mcp 工具同协议并入）

```python
class Tool(Protocol):
    name: str
    description: str                          # 进入 LLM 的工具说明
    parameters: dict                          # JSON Schema（LLM tool calling 用）
    permission: Permission                    # safe / network / destructive

    async def run(self, args: dict, ctx: ToolCtx) -> ToolResult: ...
```

**执行规则（tools 模块保证，写入契约测试）**：`safe` 直行；`network` 经 GateKeeper；`destructive` 需授权清单中该 check_id 显式在白名单；参数先过 JSON Schema 校验，失败立即返回 `ToolError(code="schema")`，不抛异常。

## §4 LLM 接缝（agents ↔ 任意 OpenAI 兼容服务）

```python
class LLMClient(Protocol):
    """唯一 LLM 出口。实现方：openai 兼容 HTTP；测试方：mock 回归。"""
    async def complete(
        self, messages: list[LLMMessage], *,
        tools: list[dict] | None = None,       # OpenAI tools schema
        model: str | None = None,              # 覆盖全局配置
        max_tokens: int | None = None,
    ) -> LLMResponse: ...
```

**错误语义**：网络/5xx 重试 2 次（指数退避）后抛 `LLMUnavailable` → agents 走降级路径；usage 必须回填（预算熔断与 agent_traces 依赖它）。

## §5 存储接缝（所有模块 ↔ store）

```python
class Store(Protocol):
    # —— 扫描 ——
    async def create_scan(self, target_id: str, requested_checks: list[str]) -> ScanRow: ...
    async def transition_scan(self, scan_id: str, event: ScanEvent, *,
                              trigger: str, reason: str | None = None,
                              phase: ScanPhase | None = None) -> ScanRow: ...
                              # phase_done 迁移时同步推进 scan.phase（断点恢复粒度）
    async def get_scan(self, scan_id: str) -> ScanRow: ...
    async def save_approval_request(self, scan_id: str, req: ApprovalRequest) -> None: ...
    async def get_approval_request(self, scan_id: str) -> ApprovalRequest: ...
    async def fail_scan(self, scan_id: str, error_ctx: str) -> ScanRow: ...
    async def list_scans(self, states: list[ScanState] | None = None) -> list[ScanRow]: ...
    # —— 授权（D1）——
    async def save_authorization(self, rec: AuthorizationRecord) -> None: ...
    async def match_authorizations(self, url: str) -> list[AuthorizationRecord]: ...
    async def list_authorizations(self) -> list[AuthorizationRecord]: ...
    async def revoke_authorization(self, target_pattern: str) -> None: ...
    # —— 插件注册（M4：skills/mcps 持久化）——
    async def save_plugin_registration(self, reg: PluginRegistration) -> None: ...
    # 同名（kind+name）重存 = 覆盖
    async def list_plugin_registrations(self, kind: str) -> list[PluginRegistration]: ...
    async def remove_plugin_registration(self, kind: str, name: str) -> None: ...
    # —— trace（D2，不变量 D 的落点）——
    async def append_http_trace(self, row: HttpTraceRow) -> str: ...   # 返回 trace_id
    async def update_http_trace(self, trace_id: str, *, status: int | None,
                                 latency_ms: float | None) -> None: ...
    async def append_agent_trace(self, row: AgentTraceRow) -> None: ...
    # —— agent 执行流事件（M6 §6：结构化明细，schema v3）——
    async def append_agent_event(self, scan_id: str, role: str, seq: int,
                                 event_type: AgentEventType, payload: dict) -> None: ...
    # seq 由写入方保证同一 scan+role 内递增
    async def get_agent_events(self, scan_id: str,
                               role: str | None = None) -> list[AgentEventRow]: ...
    # 按 role 过滤；组内 seq 升序（无 role 时按 role 分组 + 组内 seq）
    # —— finding / 证据 ——
    async def save_evidence(self, finding_id: str, ev: Evidence) -> str: ...   # finding_id=外键关联
    async def upsert_finding(self, f: Finding) -> None: ...
    async def get_findings(self, scan_id: str,
                           statuses: list[str] | None = None) -> list[Finding]: ...
    # —— 查询视图 ——
    async def get_trace_timeline(self, scan_id: str,
                                 finding_id: str | None = None) -> TraceView: ...
    async def get_finding_chain(self, finding_id: str) -> FindingChain: ...
```

**语义约束**：`transition_scan` 内部同事务写 `scan_events`（不变量 B）；写者是单队列串行（WAL）；实现可换（SQLite→PG）只要契约测试绿。审批单与失败上下文分列存（`approval_json` / `error_ctx`，schema v2）：`fail_scan` 不得覆盖审批单（M0 终审 Important-4）。

## §6 出站门卫接缝（engine/tools ↔ auth）

```python
class GateKeeper(Protocol):
    """全系统唯一出站口。实现 = auth.AuthGuard。"""
    async def check(self, req: OutboundRequest, *, ci: bool | None = None) -> GuardDecision: ...
    async def send(self, req: OutboundRequest, *,
                   session: SessionInfo | None = None,
                   timeout: float = 30.0) -> BaselineResponse: ...
    async def request_approval(self, req: ApprovalRequest) -> ApprovalRequest: ...
    async def record_approval(self, decision: ApprovalDecision,
                              req: ApprovalRequest) -> AuthorizationRecord: ...
```

**语义约束（负向安全测试逐条验证）**：`send` 内部顺序固定为 **查清单 → 校验检测项 → 限速 → 先落 http_trace → 发包**；`allowed=False` 时绝不发包；CI 模式不交互直接拒。

## §7 状态机接缝（orchestrator 的纯函数核心）

```python
class ScanState(str, Enum):
    CREATED = "created"
    AWAITING_APPROVAL = "awaiting_approval"
    REJECTED = "rejected"
    AUTHORIZED = "authorized"
    RUNNING = "running"
    PAUSED = "paused"
    FAILED = "failed"
    CANCELLED = "cancelled"
    COMPLETED = "completed"
    RETESTING = "retesting"

class ScanPhase(str, Enum):
    RECON = "recon"
    CRAWL = "crawl"
    ANALYZE = "analyze"
    DETECT = "detect"
    VERIFY = "verify"
    TRIAGE = "triage"
    REPORT = "report"

class ScanEvent(str, Enum):
    SUBMIT = "submit"
    AUTHORIZE = "authorize"
    APPROVE = "approve"
    REJECT = "reject"
    SCHEDULE = "schedule"
    PHASE_DONE = "phase_done"
    COMPLETE = "complete"
    FAIL = "fail"
    RETRY = "retry"
    PAUSE = "pause"
    RESUME = "resume"
    CANCEL = "cancel"
    RETEST = "retest"
    RETEST_DONE = "retest_done"

def next_state(current: ScanState, event: ScanEvent) -> ScanState:
    """纯函数迁移表。非法组合抛 IllegalTransition(current, event)。
    这是全系统唯一的状态决策点——单测迁移矩阵即覆盖全部状态逻辑。"""

def next_phase(current: ScanPhase) -> ScanPhase | None: ...
```

**迁移矩阵（契约的一部分）**：

| 当前状态 | 事件 | 目标状态 |
|---|---|---|
| created | submit | awaiting_approval（清单未命中，进入人工审批） |
| created | authorize | authorized（清单内目标直通） |
| awaiting_approval | approve | authorized |
| awaiting_approval | reject | rejected（终态） |
| authorized | schedule | running |
| running | phase_done | running（phase 推进，状态不变） |
| retesting | phase_done | retesting（复测逐 phase 推进；D 线 M5 补充） |
| retesting | fail | failed（复测失败可走 failed→retry 回路；D 线 M5 补充） |
| running | complete | completed |
| running | fail | failed |
| running | pause | paused |
| running | cancel | cancelled（终态） |
| paused | resume | running（回 scan.phase 断点） |
| paused | cancel | cancelled（终态） |
| failed | retry | running |
| failed | cancel | cancelled（终态） |
| completed | retest | retesting |
| retesting | retest_done | completed |

---

## 共享契约测试（tests/contracts/）

每个协议一份套件，实现方继承即可：

```python
class DetectorContractTest:            # tests/contracts/test_detector.py
    def make_sut(self) -> Detector: ...
    # 契用例：同输入两次调用结果一致（可复现）
    #        候选必带 evidence_id / check_id 与 self.check_id 一致
    #        ctx.send 抛 OutboundError 时不产生 finding、不抛出
class VerifierContractTest: ...        # 时间型多数决 / 低影响断言
class ToolContractTest: ...            # schema 校验先行 / 权限路由 / 不抛异常
class LLMClientContractTest: ...       # 重试后抛 LLMUnavailable / usage 回填
class StoreContractTest: ...           # transition 原子性 / trace 先行 / 视图正确
class GateKeeperContractTest: ...      # 未授权零发包 / 顺序断言 / CI 拒绝
class StateMachineMatrixTest: ...      # 全组合 × 合法/非法
```

MVP 七个检测器、未来任意第三方检测器/工具/存储实现，都跑同一套契约测试。
