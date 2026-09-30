# 模块职责与边界矩阵（并行开发执行依据）

> 每个模块回答四件事：**做什么 / 不做什么（归谁）/ 允许 import 谁 / 对外契约面**。配合[并行策略](#并行工作流)与[唯一归属表](#唯一归属表)，任两个模块的交界处只有一条规则可查。单模块详情见各 [01–13 文档](./README.md)。

## 唯一归属表（一件事只归一个模块）

| 事 | 唯一归属 | 其他人怎么用 |
|---|---|---|
| 出站 HTTP 请求 | `auth` 的 `GateKeeper.send()` | engine/tools 只构造 `OutboundRequest` 交给它 |
| 状态迁移决策 | `contracts.next_state()` 纯函数 | 只有 orchestrator 调用并落库 |
| SQL / 持久化 | `store` | 其他人只调 `Store` 协议方法 |
| LLM 调用 | `agents` 的 `LLMClient` | 只有 AgentSession 内部使用 |
| payload 与检测规则 | `vulndb`（数据）+ `engine`（执行） | 报告/授权只读 CheckDef 派生信息 |
| 误报过滤 / 研判 | `agents` Triage 角色 | 输出 TriageOutput，engine/orchestrator 消费 |
| 终端交互 / HTTP 端点 | `cli` / `api` | service 不感知入口形态 |
| 契约类型定义 | `contracts` 包 | 所有人 import，无人绕过自定义跨模块类型 |
| MCP 进程管理 | `mcp` | tools 只收到适配好的 Tool 实例 |
| skill 脚本执行 | **无人自动执行** | 仅 agent 显式调用且走 destructive 权限 |

## 模块边界总表

| 模块 | ✅ 做什么 | ❌ 不做什么（归谁） | 允许 import | 对外契约面 | 工作流 |
|---|---|---|---|---|---|
| **contracts** | 跨模块数据类型（pydantic）、六接缝 Protocol、异常体系、状态迁移表纯函数 | 任何业务逻辑、任何 I/O、读配置 | **无**（零依赖） | 它即契约面 | M0 串行（冻结点） |
| **cli** | 命令解析（typer）、终端渲染、交互审批 UI、退出码 | 业务逻辑（→service）、碰 store/engine/agents、自己发包 | service、contracts | 消费 `StartScanRequest` 等请求模型 | D |
| **api** | FastAPI 路由、pydantic schema、错误码映射、OpenAPI | 业务逻辑（→service）、扫描执行 | service、contracts | 同 cli 一组模型；HTTP=领域异常映射表 | D |
| **service** | 用例编排（start/approve/pause/retest/trace/插件管理）、领域异常体系 | 状态规则（→next_state）、SQL（→store）、HTTP 细节（→cli/api） | orchestrator、auth、store、skills、mcp、report、contracts | `ScanService` 等用例签名 | D |
| **orchestrator** | 迁移执行（调 next_state+落事件）、phase 推进、TargetScheduler 并发、断点恢复、retest 编排 | 出站请求（→auth）、LLM（→agents）、SQL（→store）、自己跑检测（只发 phase 指令） | engine、agents、store、contracts | `EngineTask/AgentTask` 派发，收 `CandidateFinding/Verdict/角色Output` | D（mock 先行） |
| **engine** | crawler 入口发现、检测器×7、verifiers、基线采集 | 研判（→agents triage）、授权（→auth）、决定何时跑（→orchestrator）、直接写库（经编排） | contracts（经 EngineCtx.send 出站） | `Detector/Verifier` 协议；产出 `SiteMap/CandidateFinding/Verdict` | **A**（7 检测器内部再并行） |
| **agents** | AgentSession 循环、LLMClient（OpenAI 兼容）实现、四角色配置、降级、agent_traces | 直接发 HTTP（→tools→auth）、被调时机（→orchestrator）、扫描规则（→engine）、解析自由文本（输出必 schema） | tools、skills、contracts | 四角色 I/O schema（ReconOutput 等）、`LLMClient` | **B** |
| **tools** | Tool 协议注册表、权限三档路由、内置工具（http_request/run_check/读侧） | 授权判断本体（→auth GateKeeper）、MCP 进程（→mcp）、业务决策 | auth、mcp、contracts | `Tool` 协议 + `ToolResult` | B |
| **mcp** | MCP server 注册/生命周期（stdio）、list_tools 发现、MCP→Tool 协议适配、权限标注映射、挂载信任确认 | 执行扫描逻辑、绕过权限默认（无注解→network） | contracts（Tool 协议） | 交付 Tool 实例给 tools 池 | B（与 skills 互不相干，内部并行） |
| **skills** | SKILL.md 安装/解析/校验、技能索引、`load_skill` 按需加载、角色强制挂载 | 执行 skill 脚本（永不自动）、往 prompt 塞全文（只注索引） | contracts | `SkillMeta/SkillContent` | B |
| **auth** | 授权清单匹配（pattern/过期/检测项）、审批单生成、令牌桶限速、`GateKeeper.check/send`（先落 trace 再发包）、授权生命周期 | 构造请求内容（调用方的事）、状态迁移（→orchestrator）、扫描决策 | store、contracts | `GateKeeper` 协议、`GuardDecision`、授权域类型 | **C** |
| **vulndb** | CheckDef 定义/加载/校验、detector/verifier 工厂绑定、检测项目录供给 | 执行检测（→engine）、授权判断（→auth） | contracts | `CheckDef` 全 schema | A（随检测器线） |
| **store** | SQLite 访问（WAL 单写）、迁移、事务原子性、三个查询视图 | 任何业务语义（谁在何时写什么由上层定） | contracts | `Store` 协议、存储行类型 | C |
| **report** | 报告数据组装、Jinja2 渲染（MD/HTML）、重渲染、HTML 转义 | 研判（→triage）、叙事生成（消费 ReportOutput，缺则纯模板） | store、vulndb、contracts | 渲染产物 + `vh report gen` 用例 | C（M5 前任意时点） |
| **lab/（非模块）** | DVWA docker-compose、一键初始化 | — | — | `make lab-up` | 随 M0，独立并行 |
| **CI（非模块）** | import-linter 门禁、契约测试、DVWA 集成 | — | — | workflows | 随 M0 起持续 |

## 边界五律（适用于所有模块，PR 审查清单）

1. **只经契约**：跨模块传的每个对象、调的每个方法，定义必须能在 `contracts/` 或契约文档里指出来——指不出来就是越界。
2. **方向单向**：只 import 依赖表里列的模块；下层永远不知道上层存在；engine 与 agents 互相不可见。
3. **出口唯一**：任何出站包必经 `GateKeeper.send`；CI 里 import-linter + 负向测试双保险。
4. **状态唯一**：改 scan.state 只能走 orchestrator 的 transition（内部调 next_state）；别处直接 UPDATE 即 bug。
5. **不越权代劳**：边界表里"❌ 归谁"的事不做——哪怕"顺手写了更方便"，并行开发时这就是冲突源。

## 并行工作流

```
M0（串行冻结点）: contracts + 契约测试骨架 + lab 靶场
        ↓ 冻结后同时铺开
A 线: vulndb + engine（7 检测器可再拆 7 个并行位）
B 线: agents + tools + mcp + skills（mcp 与 skills 内部并行）
C 线: auth + store + report
D 线: orchestrator + service + cli/api（对契约 mock 先行）
        ↓ 汇合① M1: 各线最小实现合入，DVWA 端到端竖切跑通
        ↓ M2/M3/M4 = 天然并行窗口（三线互不阻塞）
        ↓ 汇合② M5: 并发调度 + FastAPI + retest + CI 全绿
```

- 各线的"完成"定义：本线模块的**契约测试 + 单测**绿（不依赖其他线的真实现）。
- 合入顺序只约束 M1/M5 两次汇合；汇合之间各线自由推进、自由合并主干（短分支 + CI 门禁）。
- 跨线唯一协调物是**契约变更**：改 contracts 必须 PR 里同步双方契约测试并 @ 对应线 owner。
