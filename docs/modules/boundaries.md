# 模块职责与边界矩阵（并行开发执行依据）

> 每个模块回答四件事：**做什么 / 不做什么（归谁）/ 允许 import 谁 / 对外契约面**。配合[并行策略](#并行工作流)与[唯一归属表](#唯一归属表)，任两个模块的交界处只有一条规则可查。单模块详情见各 [01–12 文档](./README.md)。

## 唯一归属表（一件事只归一个模块）

| 事 | 唯一归属 | 其他人怎么用 |
|---|---|---|
| 出站 HTTP 请求 | `auth` 的 `GateKeeper.send()` | engine/tools 只构造 `OutboundRequest` 交给它 |
| 状态迁移决策 | `contracts.next_state()` 纯函数 | 只有 orchestrator 调用并落库 |
| SQL / 持久化 | `store` | 其他人只调 `Store` 协议方法 |
| LLM 调用 | `agents` 的 `LLMClient` | 只有 AgentSession 内部使用 |
| payload 与检测规则 | `vulndb`（数据）+ `engine`（执行） | 报告/授权只读 CheckDef 派生信息 |
| 误报过滤 / 研判 | `agents` Triage 角色 | 输出 TriageOutput，engine/orchestrator 消费 |
| HTTP 端点（唯一入口） | `api` | service 不感知 HTTP 形态 |
| 契约类型定义 | `contracts` 包 | 所有人 import，无人绕过自定义跨模块类型 |
| MCP 进程管理 | `mcp` | tools 只收到适配好的 Tool 实例 |
| skill 脚本执行 | **无人自动执行** | 仅 agent 显式调用且走 destructive 权限 |

## 模块边界总表

| 模块 | ✅ 做什么 | ❌ 不做什么（归谁） | 允许 import | 对外契约面 | 工作流 |
|---|---|---|---|---|---|
| **contracts** | 跨模块数据类型（pydantic）、六接缝 Protocol、异常体系、状态迁移表纯函数 | 任何业务逻辑、任何 I/O、读配置 | **无**（零依赖） | 它即契约面 | M0 串行（冻结点） |
| **api** | FastAPI 路由、pydantic schema、审批端点、错误码映射、OpenAPI | 业务逻辑（→service）、扫描执行 | service、contracts | 请求/响应模型 + 领域异常→HTTP 映射表 | D |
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
| **report** | 报告数据组装、Jinja2 渲染（MD/HTML）、重渲染、HTML 转义 | 研判（→triage）、叙事生成（消费 ReportOutput，缺则纯模板） | store、vulndb、contracts | 渲染产物 + `GET /scans/{id}/report` 用例 | C（M5 前任意时点） |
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
D 线: orchestrator + service + api（对契约 mock 先行）
        ↓ 汇合① M1: 各线最小实现合入，DVWA 端到端竖切跑通
        ↓ M2/M3/M4 = 天然并行窗口（三线互不阻塞）
        ↓ 汇合② M5: 并发调度 + FastAPI + retest + CI 全绿
```

- 各线的"完成"定义：本线模块的**契约测试 + 单测**绿（不依赖其他线的真实现）。
- 合入顺序只约束 M1/M5 两次汇合；汇合之间各线自由推进、自由合并主干（短分支 + CI 门禁）。
- 跨线唯一协调物是**契约变更**：改 contracts 必须 PR 里同步双方契约测试并 @ 对应线 owner。

---

# M2 / M3 / M4 并行执行计划（M1 汇合后，三线同步进行）

> 基线：`main @ 4da05e2`（M1 四线汇合，DVWA 竖切全绿）。三条线**同时开工、互不阻塞**，
> 全部组件已在 main（B 线 agents/tools/mcp/skills、A 线 engine/vulndb、C 线 report 均已合入）——
> 本轮是**接线与真机全绿**，不是从零建造。
>
> **共同纪律**（三条线一律遵守）：
> 1. 分支一律从 `main` 切，worktree 放 `.worktrees/<名>`（`.gitignore` 已忽略），主工作树留作集成。
> 2. 完成定义 = 本线任务全过 + 四连门禁绿（`uv run pytest / ruff check . / pyright / lint-imports` 5 契约）。
> 3. 契约变更遵守变更纪律：contracts 包 + 契约文档 + 双方契约测试三处同步，提交信息标注 @受影响线。
> 4. 真机验收统一 `make lab-up && VH_LAB=1 uv run pytest tests/integration -v`。
> 5. 合入顺序不约束完成先后；先完成者先合，后合者负责冲突裁决（以本文件边界表为据）。

## M2 — 智能层接线（LLM 研判/叙事替换降级）✅ 已合入 main（f9aef40）

| 项 | 内容 |
|---|---|
| **目标** | B 线 Agent Runtime 真实接入管线：ANALYZE/TRIAGE/REPORT 三 phase 从"降级空跑/模板"升级为真实 LLM 研判与叙事，且拔掉 LLM 依旧完整（降级回归不可破） |
| **分支地址** | 分支 `feature/m2-agents`，worktree `.worktrees/m2-agents`，基线 `main@4da05e2` |
| **资源** | 已合入的 agents（AgentSession/四角色/roles YAML/降级）、tools（内置工具池）、report（narratives 注入位）；改动面：`service/runtime.py`、`orchestrator/pipeline.py`、`agents/roles/*`、`.env.example` |
| **具体任务** | ① env 全量接线：`VH_LLM_BASE_URL / VH_LLM_API_KEY / VH_LLM_MODEL` 进 runtime 配置注入 LLMClient；同批清账 `VH_DB_PATH / VH_TARGET_RATE / VH_CI`（M0 终审 Important-2）② pipeline ANALYZE→ReconAgent：SiteMap 摘要进、ReconOutput 出（入口标注 + LoginPlan），登录执行产出 `SessionInfo` 注入后续出站 ③ pipeline TRIAGE→TriageAgent：verified findings→TriageOutput，`triage_reason` 真实落库替换"LLM 未配置"降级文案 ④ pipeline REPORT→ReportAgent：ReportOutput 叙事注入 `ReportGenerator.generate(narratives=…)` ⑤ 每次真实 LLM 调用落一行 `agent_traces`（消息摘要/工具序列/token）⑥ 降级回归：无 `VH_LLM_*` 时三 phase 自动走既有降级路径，扫描仍 completed |
| **边界** | 做：agents 配置与角色 YAML、runtime 装配、pipeline 三个 phase 分支。不做：不改 engine/vulndb 检测逻辑；不改 tools/mcp/skills 内部；不动 Store 契约（M4 管）；LLM key 只经 env，绝不入 git/报告 |
| **验收标准** | VH_LAB=1 DVWA 竖切：`triage_reason` 为真实判定理由（非降级文案）且 `agent_traces ≥ 3` 行；报告含叙事段落；**拔掉 LLM 配置重跑仍 completed**（降级不破）；四连门禁绿 |

## M3 — 检测器全家桶真机全绿（7/7 confirmed）

| 项 | 内容 |
|---|---|
| **目标** | DVWA security=low 登录态下 7 类检测器全部 confirmed——spec M3 验收的硬指标 |
| **分支地址** | 分支 `feature/m3-detectors`，worktree `.worktrees/m3-detectors`，基线 `main@4da05e2` |
| **资源** | 已合入的 engine（7 检测器/7 验证器/爬虫）、auth（AuthGuard）；改动面：`auth/guard.py`（body 消费）、`engine/*`（登录会话注入）、契约 `authz.py/engine.py`（兼容扩展）、`tests/integration/` |
| **具体任务** | ① `auth.send` 消费 `OutboundRequest.body/content_type`（A 线已冻结字段、C 线消费缺口——POST 型检测解锁：cmd 表单变体/file-upload multipart）；补 `OutboundRequest.headers`（B 线 http_request 工具需要）② DVWA 登录会话建模：凭据经 env（`VH_LAB_USER/PASS`），登录执行器产出 `SessionInfo`（PHPSESSID）注入 pipeline 全程出站 ③ `file-upload` destructive 显式授权路径真机走查：审批单勾选才放行、未勾选负向拒绝 ④ 新增 `tests/integration/test_m3_full.py`：登录态 7/7 检测 confirmed（sqli-blind-time 容差断言：≥2 次多数决）⑤ 契约扩展 `BaselineResponse.trace_id`（A 线遗留：evidence 直连 http_trace 行，三处同步）⑥（可选尾项）Attack agent 疑难 payload 增强接入 detect |
| **边界** | 做：engine/auth 内改动 + 契约兼容扩展三处同步。不做：不改 agents 内部逻辑（只消费 M2 产出）；不改 vulndb YAML 语义；DVWA 凭据只经 env |
| **验收标准** | `VH_LAB=1` 集成测试 **7/7 confirmed**；destructive 未授权零发包负向绿；M1 竖切回归不破；四连门禁绿 |

## M4 — 插件面（MCP + Skill 全路由收口）

| 项 | 内容 |
|---|---|
| **目标** | MCP 与 skill 从"可用的库"变成"可运营的面"：API 全路由 + 注册持久化 + 真机挂载实测 + 可拔 |
| **分支地址** | 分支 `feature/m4-plugins`，worktree `.worktrees/m4-plugins`，基线 `main@4da05e2` |
| **资源** | 已合入的 mcp（stdio client/信任确认）、skills（安装/索引/加载）、api/service 骨架；改动面：`api/routes_*.py`、`service/plugin_service.py`（新）、`store/`（契约扩展）、`contracts/protocols.py` |
| **具体任务** | ① PluginService + `GET/POST/DELETE /skills`、`GET/POST/DELETE /mcps` 路由（api 全路由收口，M5 的 OpenAPI 快照门禁前置条件）② 注册持久化：Store 契约扩展（skills/mcps 注册表：list/save/remove，三处同步）——B 线遗留协调项 ③ MCP 真机：挂一个真实 MCP server（stdio，如 echo/探测类），经工具池完成一次辅助检测动作（信任确认流程走查）④ Skill 真机：安装一个开源 SKILL.md（anthropics/skills 或同级），索引注入 + `load_skill` 按需加载在某角色生效（强制挂载走查）⑤ 清账 M0 终审 Important-4：`fail_scan` 覆盖 `error_ctx` 审批单导致 approval 端点 500——修复（解析失败转 `ScanNotFound` 或迁独立字段）⑥ 拔插件回归：无任何 MCP/skill 时 DVWA 竖切照常（负向测试固化） |
| **边界** | 做：api/service/store 的契约扩展与插件装配、mcp/skills 的对外接线。不做：不改 agents 引擎与 engine 检测逻辑；不改 LLM 相关（M2 管）；MCP 信任模型文档（07/08 模块文档）随实现同步 |
| **验收标准** | MCP 工具真实参与一次扫描动作（trace 有 initiator 归因）；skill 生效有证据（agent prompt/行为变化）；拔掉全部插件 DVWA 竖切仍绿；OpenAPI 含全路由；四连门禁绿 |

## 分支地址总表

| 线 | 分支 | worktree | 基线 | 状态 |
|---|---|---|---|---|
| M0 | `feature/m0-foundation`（保留标记） | 主工作树 | — | ✅ 已合入（aa41310） |
| M1-A | `feature/a-line-engine-vulndb`（已并归删除） | 主工作树 | aa41310 | ✅ 已合入 |
| M1-B | `feature/b-line-agents`（已并归删除） | `.worktrees/b-line-agents`（已清） | 757963b | ✅ 已合入 |
| M1-C | `feature/c-line`（已并归删除） | `.worktrees/c-line`（已清） | 757963b | ✅ 已合入 |
| M1-D | `feature/d-line`（已并归删除） | `.worktrees/d-line`（已清） | 757963b | ✅ 已合入 |
| M1 汇合 | `feature/m1-integration`（已并归删除） | 主工作树 | aa41310 | ✅ 合入 main（4da05e2） |
| **M2** | `feature/m2-agents`（已并归删除） | `.worktrees/m2-agents`（已清） | 4da05e2 | ✅ 合入 main（f9aef40） |
| **M3** | `feature/m3-detectors` | `.worktrees/m3-detectors` | 4da05e2 | ✅ 合入 main（ff5538c，登录态 7/7 confirmed） |
| **M4** | `feature/m4-plugins` | `.worktrees/m4-plugins` | 4da05e2 | ✅ 合入 main（0731573，真机 9/9 绿） |
| **M5** | `feature/m5-finishing` | 主工作树 | 5f1b464 | ✅ 达成（2026-10-01 六绿终验，待合入 main） |

> 已删除线分支的完整历史保存在 main 的 merge 提交里（`git log --merges` 可查）。
> 汇合②（M5）✅ 2026-10-01 达成（`feature/m5-finishing`，终验六绿）：多目标并发真机实测、
> retest、HTML 报告、OpenAPI 快照门禁、CI/CD 三流水线（ci/integration/release）、文档收口。

---

# 全局并行协议（ADR-0001 / 解耦教义，对所有并行窗口生效）

## 文件所有权三列（每张并行卡必带）

| 类别 | 规则 | 本项目实例 |
|---|---|---|
| **独占文件** | 只有 owner 线可改 | M2 独占 `orchestrator/phases/analyze.py` |
| **共享追加面** | 任何线可追加，不可改写他人条目 | `orchestrator/phases/registry/`（目录级新增 `*_registration.py`）、`docs/contracts/*`、`tests/contracts/test_importable.py` |
| **禁改文件** | 需要改 = 向 owner 提变更请求，串行处理 | 他人禁改 `orchestrator/pipeline.py` 本体、`service/runtime.py`（重构后） |

## 合并顺序协议

1. 先完成先合；后完成**必须先 rebase 再合**（禁止三方手术式融合）。
2. 契约变更 = 独立小 PR **先行合入 main**，记入 `contracts/CHANGELOG.md`；消费线开工前取契约。
3. CI 对每线跑 `git merge-tree` 冲突干跑，>0 冲突文件即红。
4. 融合工艺：权威版本对照重建起步，禁增量标记剥离；提交前冲突标记必须为零。

## 汇合点形态（✅ 2026-10-01 重构落地，replay 验收 0 冲突）

```
orchestrator/phases/{recon,crawl,detect,verify}.py + registry/engine_registration.py   引擎系独占
orchestrator/phases/{analyze,triage,report}.py + registry/agents_registration.py        智能系独占
orchestrator/phases/registry/session_registration.py + service/login_wiring.py          会话系独占
service/plugins_wiring.py                                                              插件系独占
orchestrator/phases/registry/（目录级新增 *_registration.py）                          共享追加面
orchestrator/{pipeline.py(79行分发器),scan_context.py,phases/base.py} / service/runtime.py(89行)  禁改（变更走 owner）
```

新特性接入检验：**新增 handler 文件 + 新增 registration 文件**即可完成（目录发现制，
零共享编辑）；若还需编辑 pipeline/runtime 本体，说明接缝放错——先改设计再写代码。
护栏：`make replay`（并行重演 0 冲突验收）/ `make dryrun`（分支 vs main 干跑）/
`make markers`（冲突标记检查）/ 契约指纹锁（tests/contracts/test_fingerprint.py）。

> 词汇定义见根目录 [GLOSSARY.md](../../GLOSSARY.md)；完整方法论见
> [docs/architecture/decoupling-doctrine.md](../architecture/decoupling-doctrine.md)；
> 决策记录见 [docs/adr/0001](../adr/0001-phase-registry-decoupling.md)。
