# VulnHound 设计文档 — Web 外部站点漏洞扫描系统

日期：2026-09-30
状态：已与需求方逐节确认
阶段：brainstorming 产出 → 待写实施计划（writing-plans）

---

## 1. 项目概述

VulnHound 是一个**面向授权目标的 Web 外部站点漏洞扫描系统**，多 agent 架构：具备自研 agent runtime、MCP 工具接入能力、可安装开源 skill 的 skill 系统；扫描由确定性引擎与 LLM agent 协作完成，全程 human-in-the-loop 授权管控，输出带完整证据链的报告。

### 1.1 核心流程

```
入口发现 → 构造请求 → 发送Payload → 分析响应 → 漏洞确认 → 报告生成
```

围绕 HTTP 请求响应做「检测 + 验证」闭环：检测（资产/URL/参数/接口/指纹/规则匹配）由引擎负责，验证（payload/响应/POC/误报过滤）由引擎+agent 协作负责。授权是合法前提，报告与复测是闭环收尾。

### 1.2 合法性边界（硬约束）

- **只扫描已授权目标**。AuthGuard 是唯一出站请求出口，fail-closed：未授权目标一个包都发不出去。
- 验证动作遵守低影响原则：无害 canary、最小延时、可清理则清理。
- 主验证环境为本地 DVWA 靶场（docker-compose）。对任何外部真实目标使用时，授权工作流强制生效。

## 2. 已确认的决策记录

| # | 决策点 | 结论 |
|---|--------|------|
| D1 | 产品形态 | CLI 核心 + FastAPI 后端：service 层即 FastAPI 应用（CLI 进程内直调 service 函数；同一 service 层挂 FastAPI 路由即 `vh server` API 后端，CI/未来 Web 面板共用） |
| D2 | 技术栈 | Python（asyncio + httpx + pydantic + FastAPI + uvicorn + SQLite + Jinja2） |
| D3 | 智能分布 | 混合架构：确定性引擎做检测（快/可复现/便宜），LLM agent 做研判（入口分析/误报过滤/POC 决策/报告叙事） |
| D4 | LLM 接入 | OpenAI 兼容协议，base_url/api_key/model 全可配；不绑特定厂商 SDK |
| D5 | 漏洞库 MVP | 注入四件套（SQLi 报错/时间盲注、反射 XSS、命令注入、文件包含）+ 敏感信息泄露 + 文件上传；弱口令/跳转/越权/SSRF 排二期 |
| D6 | 授权机制 | 白名单 + 授权工作流：新目标首次扫描人工 y/n 审批后入本地授权清单（含检测项与有效期），清单内可静默跑（CI 依赖），CI 模式未授权直接拒绝 |
| D7 | agent 组织 | 单 Runtime 多角色：一个轻量 agent loop，多 agent = 不同配置实例；扫描状态机（纯代码）编排，在特定阶段调用 agent |

## 3. 架构总览

```mermaid
flowchart LR
    eng["安全工程师<br/>外部实体"]
    target["授权目标站点"]
    llm["LLM API"]
    mcp["MCP Server（可选）"]
    out["报告交付"]

    subgraph L1["入口层（thin，两个薄前端）"]
        cli(["vh CLI 命令"])
        api(["FastAPI 后端 · vh server"])
    end
    subgraph L2["业务与编排"]
        svc(["service 业务用例<br/>pydantic 模型共享"])
        orch(["orchestrator<br/>状态机 + 多目标调度"])
    end
    subgraph L3["能力层"]
        engine(["engine<br/>爬虫/检测器×7/验证器"])
        agents(["agents<br/>Recon/Attack/Triage/Report"])
        guard(["auth · AuthGuard<br/>授权清单+限速+trace"])
        tools(["tools 工具池<br/>内置 + MCP（权限三档）"])
        skills(["skills<br/>SKILL.md 兼容·可安装"])
    end
    store[("store · SQLite<br/>D1/D2 + trace 四表")]
    report(["report · Jinja2<br/>MD/HTML 渲染"])

    eng -->|"命令 / HTTP"| cli & api
    cli & api -->|"请求模型"| svc
    svc -->|"状态操作/编排"| orch
    orch -->|"phase 指令"| engine & agents
    engine & agents -->|"出站（唯一出口）"| guard
    guard -->|"探测/payload/POC（限速）"| target
    agents -->|"研判/叙事"| llm
    tools -->|"MCP 工具"| mcp
    skills -.->|"技能注入"| agents
    engine & agents -.->|"落库/取证"| store
    store -->|"findings+证据"| report
    report -->|"报告"| out
```

> 分层依赖规则与六个接缝见第 4 节；四张系统级 DFD 图见 [docs/diagrams/](../../diagrams/)。

职责边界：

- **引擎**：爬取、payload 发送、规则匹配、POC 重放 —— 快、可复现、便宜。
- **Agent**：入口研判、登录会话建模、疑难 payload 构造、误报过滤、报告叙事 —— 需要判断力的事。
- **状态机**（纯代码，非 LLM）：决定"现在该谁干活"。
- **AuthGuard**：唯一出站请求出口，引擎与 agent 工具都从它过。

## 4. 模块清单与依赖规则（解耦设计）

### 4.1 单向依赖规则（硬约束，CI 可用 import-linter 检查）

```
cli / api(FastAPI) → service → orchestrator → engine / agents → tools → auth → store
                                ↑ 编排层是唯一同时知道引擎和 agent 的地方
engine ──✗──> agents（引擎不 import agent；agent 不 import 引擎）
禁止横向 import；禁止下层 import 上层；依赖图无环。
```

### 4.2 六个稳定接缝（Port-Adapter）

| 接缝 | 协议/接口 | 解耦效果 |
|---|---|---|
| 检测器 | `Detector.detect(entry, baseline, ctx) → list[CandidateFinding]` | 加漏洞=加类+YAML，调度/状态机/报告零改动 |
| 验证器 | `Verifier.verify(candidate) → confirmed/refuted/inconclusive` | 检测与验证独立演进，可复用 |
| 工具 | `Tool(name, json_schema, permission, run)` | 内置工具与 MCP 工具同协议，agent 不感知工具来源 |
| LLM | `LLMClient` 抽象 | runtime 不绑 openai SDK；可 mock、可降级、换协议只动一处 |
| 存储 | `Store` 接口 | SQLite 实现可换 PG，业务零感知 |
| HTTP 出口 | AuthGuard 包装的 client | 授权/限速/trace 横切层，业务代码不感知 |

### 4.3 数据契约（模块间只传结构化数据）

- 引擎 ↔ agent 只通过 `SiteMap / Entry / CandidateFinding / Finding` 交互；agent 输出强制 JSON schema，引擎代码消费。
- vulndb YAML（数据）与 detector 类（逻辑）分离；报告/授权展示/调度全从 YAML 派生。
- 报告数据与 Jinja2 模板分离。
- 可插拔件：MCP server（挂/摘）、skill（装/卸）、vulndb 条目（加 YAML）、检测器（加类）、agent 角色（加配置）、报告模板（换文件）。全部不动核心代码。

**解耦验收标准**：每个模块能回答"做什么/怎么用/依赖谁"；依赖方向单一无环；拔掉任一可插拔件（LLM、MCP、某检测器）系统仍可运行。

## 5. 扫描状态机（重新设计）

```mermaid
flowchart LR
    eng["安全工程师<br/>vh CLI / FastAPI"]
    ci["CI / CD（--ci 模式）"]
    report_out["报告交付"]
    rejected_out["rejected 终态<br/>未授权 / fail-closed"]
    cancelled_out["cancelled 终态"]
    authlist[("D1 授权清单")]
    events[("D2 scan_events<br/>迁移轨迹")]

    created(["created<br/>建扫描记录"]) -->|"查 D1 未命中"| awaiting(["awaiting_approval<br/>human-in-loop 卡点"])
    awaiting -->|"批准 y"| authorized(["authorized<br/>待调度"])
    awaiting -->|"拒绝 n"| rejected_out
    ci -.->|"未授权·不交互"| rejected_out
    authorized -->|"调度启动"| running(["running<br/>phase: recon→…→report"])
    running -->|"报告产出"| completed(["completed 终态<br/>报告已产出"])
    completed -->|"vh scan retest"| retesting(["retesting<br/>重放 POC"])
    retesting -->|"复测完成"| completed
    running -->|"pause/崩溃"| paused(["paused<br/>断点保存"])
    paused -->|"resume·回断点"| running
    running -->|"阶段异常"| failed(["failed<br/>保留上下文"])
    failed -->|"从断点重试"| running
    failed -->|"cancel"| cancelled_out
    completed -->|"报告文件"| report_out
    awaiting -.->|"读取/写入授权"| authlist
    created & running & completed -.->|"每次迁移落事件<br/>（时间戳+触发者）"| events

    classDef terminal fill:#fdecea,stroke:#c0392b
    class completed,rejected_out,cancelled_out terminal
```

顶级状态：`created / awaiting_approval / rejected / authorized / running / paused / failed / cancelled / completed / retesting`。running 内部以 `phase` 字段推进：`recon → crawl → analyze → detect → verify → triage → report`（不做成顶级状态）。完整版（含状态说明表）见 [docs/diagrams/state-machine.md](../../diagrams/state-machine.md)。

设计决定与不变量：

1. 顶级状态少而硬，phase 是 running 内的进度子字段 —— 加新检测器/新 agent 环节只加 phase，不改状态机；断点恢复统一为"回到 scan.phase 记录的位置"。
2. **不变量 A**：任何出站请求必须发生在 `authorized` 及之后的状态（AuthGuard 硬编码强制，fail-closed）。
3. **不变量 B**：状态迁移只由 Orchestrator 执行，落库带时间戳与触发者（scan_events 表）。
4. **不变量 C**：每条 finding 必须挂证据链（evidence 表），无证据不进报告。
5. CI 模式：`awaiting_approval` 不交互，未授权直接 `rejected`（授权须提前人工入清单）。
6. 崩溃恢复：进程重启后运行中的 scan 置为 `paused`，可 resume。

## 6. 数据流（单目标一次扫描）

1. `vh scan start --target http://localhost:8080` → AuthGuard 查授权清单 → 未命中 → CLI 展示【目标+范围+将执行的检测项】→ y/n 审批 → 命中写入清单（含检测项与有效期）。
2. 建扫描记录 → `authorized`。
3. **recon/crawl**：crawler 产出 SiteMap（URL、表单、参数、上传点、登录口）。
4. **analyze**：Recon Agent 研判 SiteMap —— 标记可测入口、完成登录建立会话（DVWA 凭据来自配置）。
5. **detect**：各检测器并发对入口点发 payload（经 AuthGuard，per-target 限速）→ 候选 finding（规则命中，允许假阳性）。
6. **verify**：Verifier 低影响 POC 复核（时间盲注重放 ≥2 次、canary 二次确认等）。
7. **triage**：Triage Agent 研判 —— 基线响应对比、识别 WAF 拦截页/错误页伪装 → confirmed / false_positive / needs_review（判定理由落库）。
8. **report**：Report Agent 叙事 + Jinja2 渲染 Markdown/HTML → `completed`。
9. `vh scan retest <id>`：对历史 confirmed findings 重放 POC，产出修复复测结论。

## 7. Trace 体系（审计 + 取证 + 可复现）

SQLite 四张表构成完整链条：

| 表 | 记录内容 | 用途 |
|---|---|---|
| `scan_events` | 状态机每次迁移：时间戳、from→to、phase、触发者、原因 | 状态机运行痕迹 |
| `http_trace` | 每个出站请求/响应：方法、URL、耗时、状态码、响应摘要、发起者（detector/agent 工具/MCP 工具）、关联 finding | 取证 + 合规留痕，可完整回放 |
| `agent_traces` | 每次 LLM 调用：角色、消息摘要、工具调用序列、token 消耗、最终输出 | agent 行为可观测，误报可归因 |
| `evidence` | finding 证据链：原始请求/响应片段 + POC 复现步骤 | 报告取证 |

- CLI：`vh trace <scan-id>` 看时间线；`vh trace --finding <fid>` 看单个漏洞完整链路（哪个入口 → 什么 payload → 什么响应 → 谁判定为真）。
- **不变量 D**：无 http_trace 记录的请求不允许发出（先落库再发包，零遗漏）。

## 8. 漏洞库（vulndb）

数据与逻辑两层分离。`src/vulnhound/vulndb/` 下每漏洞一个 YAML：

```yaml
id: sqli-error
name: SQL注入（报错型）
severity: high
cwe: CWE-89
applies_to: [query_param, form_field]
payloads: [...]
detector: detectors.sqli.ErrorBasedDetector
verifier: verifiers.sqli.ErrorBasedVerifier
remediation: |
  使用参数化查询 / ORM，禁止拼接 SQL……
references: [https://owasp.org/...]
```

- 加漏洞 = 加 YAML（必要时配 detector/verifier 类）；报告展示、授权审批时展示的"将执行的检测类型"均从 vulndb 派生。
- payload 集支持参数化模板（按目标技术栈微调）。
- MVP 七条：`sqli-error / sqli-blind-time / xss-reflected / cmd-injection / file-inclusion / file-upload / sensitive-files`。

## 9. Agent Runtime

### 9.1 核心循环

```
AgentSession.run(task):
  loop:
    messages + tools(schema) → LLM（OpenAI 兼容 chat.completions）
    ├─ tool_calls → 校验权限标签 → 执行（出站必经 AuthGuard）→ 结果回填 → 继续
    └─ 文本输出 → 结束，输出结构化 JSON
  熔断：max_turns / max_tokens 预算，超限降级
```

组件：

- `LLMClient`（OpenAI 兼容）：base_url/api_key/model 由 `VH_LLM_*` 环境变量或配置文件设置；重试、超时、token 计量上报 agent_traces。
- `Agent` 定义：role、system_prompt、工具白名单、skill 挂载、预算（max_turns/max_tokens）。Python dataclass，YAML 可覆写。
- `Tool` 协议：name、description、JSON Schema 参数、权限标签、执行函数。
- 会话按 scan 隔离；长上下文截断（保 system + 工具结果摘要）。

### 9.2 四个角色

| 角色 | 触发时机 | 输入 | 输出（结构化 JSON） |
|---|---|---|---|
| Recon | analyze 阶段 | SiteMap 摘要 | 可测入口标注（entry_id→testable/reason/priority）、登录会话方案 |
| Attack | detect 阶段按需（增强项） | 疑难入口 + 基线响应 + payload 集 | 定制 payload 建议（带理由） |
| Triage | triage 阶段 | 候选 finding + 基线对比 + trace 摘要 | confirmed/false_positive/needs_review + 判定理由 |
| Report | report 阶段 | confirmed findings + 目标信息 | 报告叙事段落 → Jinja2 渲染 |

### 9.3 降级硬规则

LLM 不可用/超预算**不阻塞扫描**：Triage 降级为全部标 `needs_review`；Report 降级为纯模板生成；Attack 不启用。扫描永远能出结果。

## 10. 工具权限模型

| 档位 | 范围 | 执行策略 |
|---|---|---|
| `safe` | 纯读本地（get_sitemap、get_findings、load_skill） | 直接执行 |
| `network` | 出站（http_request、run_check） | AuthGuard 校验授权 + 限速 + trace 落库 |
| `destructive` | 对目标尝试性写入（文件上传尝试、存储型 XSS 注入） | 需授权清单中该检测项被显式批准；交互模式首次可二次确认 |

- MVP **不提供** agent bash 工具（安全底线；二期再评估带审批版本）。

## 11. MCP Client

- MVP 支持 stdio transport（任意命令，如 `npx -y some-mcp`）；SSE/streamable HTTP 二期。
- `vh mcp add <name> -- <command...>` 注册外部 server；启动时 `list_tools` 拉取工具清单。
- 权限映射：按 MCP 注解（readOnlyHint→safe），无注解默认 `network`（保守）。
- MCP 工具自动进入 agent 工具池（per-agent 可排除）→ nmap/ffuf/nuclei 等 MCP 封装均可挂载补能力。
- **信任边界**：MCP server 是黑盒进程，其出站行为无法逐包过 AuthGuard —— 挂载 MCP server 本身需要用户确认信任（`vh mcp add` 时交互确认）；目标级授权仍对所有内置工具强制。此边界写入文档。

## 12. Skill 系统

- 兼容 **Anthropic Agent Skills 格式**（SKILL.md：YAML frontmatter + markdown 正文，可带 scripts/、references/）。anthropics/skills 仓库及社区 skill 直接可装。
- 安装：`vh skill install <git-url> | <本地路径>` → `~/.vulnhound/skills/`；项目级 `.vh/skills/` 可覆写。`vh skill list/remove` 管理。
- 注入策略（防上下文爆炸）：
  - 运行时仅将各 skill 的 name+description 注入 agent 作为技能索引；
  - agent 通过 `load_skill(name)` 工具按需读全文；
  - 角色配置可强制挂载（如 Triage 默认挂误报模式库 skill）。
- **安全底线**：skill 内脚本不自动执行 —— 仅当 agent 显式调用，且属 destructive 权限、需授权。

## 13. 授权工作流（AuthGuard）

授权清单（SQLite `authorizations` 表）：

```yaml
target_pattern: http://localhost:8080/*
scope:
  exclude_paths: [...]
  max_rate: 5            # 默认保守限速（req/s），per-target
allowed_check_ids: [sqli-error, xss-reflected, ...]   # 来自 vulndb；"all" 须显式
expires_at: 2026-10-30
approved_by: cli:yangkun
notes: ...
```

流程：

1. 出站请求 → AuthGuard 匹配 target_pattern（且未过期）→ 未命中 → 交互模式弹审批（展示目标/范围/检测项/有效期选项）/ CI 模式直接 `rejected`（fail-closed）→ 批准后写入清单。
2. 命中但检测项不在 allowed_check_ids → 该检测器跳过，报告注明"未授权检测项未执行"。
3. `vh auth list / revoke / renew` 管理清单。
4. 限速：per-target 令牌桶，默认 5 req/s 可配（对外部目标友好）。

## 14. 检测/验证管线（引擎侧）

### 14.1 Crawler（入口发现）

- 自研轻量爬虫（httpx + selectolax；不用 scrapy —— 需要可控、能过 AuthGuard 的窄爬虫）。
- 广度优先；**同源限制**（外域只记不爬，授权边界）；深度/页数上限可配（默认 depth=3, max_pages=200）。
- 抽取：链接（URL+参数）、表单（method/action/fields）、上传点、登录表单识别。
- cookie 会话保持；DVWA 登录凭据来自配置，analyze 阶段建立会话。

### 14.2 MVP 七类检测器与验证逻辑

| 检测器 | 检测逻辑 | 验证逻辑（低影响） |
|---|---|---|
| sqli-error | payload → SQL 报错正则集（MySQL/PG/SQLite/MSSQL） | `AND 1=1` vs `AND 1=2` 响应差异 + 报错二次确认 |
| sqli-blind-time | `SLEEP(5)` 类延时对比基线 | 重放 ≥2 次多数决（抗网络抖动） |
| xss-reflected | 随机 canary 反射位置检测（HTML body/attr/JS 上下文） | canary 回显且未编码；MVP 不做浏览器级验证 |
| cmd-injection | `; echo <canary>` / `| echo` / 反引号 | canary 回显确认；时间型备选 |
| file-inclusion | 路径穿越读已知文件（/etc/passwd 等） | 内容特征匹配；RFI 二期 |
| file-upload | 上传探测文件（.php + canary 内容） | 上传后访问验证（**destructive，需显式授权**） |
| sensitive-files | 字典 GET（.git/HEAD、.env、备份文件清单） | 状态码 + 内容指纹双判定 |

统一接口：`Detector.detect(entry, baseline, ctx) → list[CandidateFinding]`；`Verifier.verify(candidate) → confirmed/refuted/inconclusive`。verified 才进 Triage。检测器并发跑（asyncio task group + per-target 限速）。

## 15. 靶场（lab/）

- docker-compose 起 DVWA（官方镜像或 vulnerables/web-dvwa）。
- `make lab-up`：起容器 + 初始化（setup.php、security=low、凭据 admin/password）。
- 集成测试直接对容器跑；**验收标准硬性化：7 类检测器在 DVWA low 下全部 confirmed**。

## 16. 多目标并发

- TargetScheduler：scan 队列 + asyncio semaphore（默认并发 3，可配）。
- per-target 独立限速与授权上下文；目标间故障隔离（一个目标失败不影响其他）。
- `vh scan start A B C` / `--targets-file targets.txt`；`vh status` 查看所有 scan 状态机快照。

## 17. 报告

- Markdown（默认）+ HTML（Jinja2 模板，证据可折叠）。
- 结构：概览（目标/时间/请求数/风险分布）→ 风险总览（按严重度）→ 每漏洞详情（证据/复现步骤/CWE/修复建议 from vulndb）→ 附录（未授权未执行的检测项、agent 判定理由、trace 索引）。
- 输出 `.vh/reports/scan-<id>.{md,html}`。

## 18. CI/CD（GitHub Actions）

- `ci.yml`：ruff lint + 类型检查（pyright）+ pytest 单测。
- `integration.yml`：services 起 DVWA 容器 → 端到端冒烟（预置授权清单 → 扫描 → 断言 confirmed 数）—— 用靶场测试扫描器本身。
- release：tag → uv build → 发布（PyPI/gh）。

## 19. 错误处理

- 出站失败：单请求幂等重试 → 检测器级熔断（连续 N 失败暂停该检测器）→ scan 级 `failed`（带上下文，可从断点重试）。
- LLM 失败：重试 2 次 → 降级路径（见 9.3）。
- SQLite 单写者（WAL 模式）；状态迁移原子（事务内改状态 + 落 scan_event）。
- 任何崩溃不留孤儿状态：重启后运行中 scan 置 `paused`。

## 20. 测试策略（四层）

1. **单测**：状态机迁移矩阵、AuthGuard 匹配/拒绝、检测器对 mock 响应的判定、vulndb YAML 加载校验、依赖规则（import-linter）。
2. **集成**：DVWA 容器端到端（真漏洞真确认）。
3. **LLM 回归**：LLMClient mock（记录 prompt 快照对比）；agent 判定用 fixture 对拍。
4. **负向安全测试**：未授权目标发包必须被拒；skill 脚本不可自动执行；CI 模式未授权必须 rejected。

## 21. 里程碑（解耦式开发：竖切先行，每期交付可运行系统）

| 里程碑 | 内容 | 验收标准 |
|---|---|---|
| **M0 骨架** | pyproject + CLI 骨架 + SQLite store + AuthGuard v1（授权清单+审批）+ HTTP client（限速+trace 落库）+ DVWA lab | 首扫 DVWA 触发审批；批准后能发包且 http_trace 有记录 |
| **M1 第一条竖切** | crawler + sensitive-files 检测器 + 状态机 v1 + Markdown 报告 v1 | 对 DVWA 扫出 ≥1 个 finding；全链路 trace 完整；**无 LLM 也完整** |
| **M2 Agent Runtime** | LLMClient + agent loop + Tool 协议 + Triage/Report agent 接入（Recon 简化版） | triage 有 agent 判定理由落库；拔掉 LLM 配置扫描仍完成（降级验证）；**接入 agent 引擎零改动** |
| **M3 检测器全家桶** | 注入四件套 + 文件上传 + 各自 verifier + Attack agent 增强 | DVWA low 下 7/7 检测器 confirmed |
| **M4 MCP + Skill** | MCP stdio client + 工具接入 + skill 安装/加载 + 挂 1 个开源 skill 实测 | 通过 MCP 工具完成一次辅助检测；skill 索引+按需加载生效；拔掉 MCP/skill 系统照常扫 |
| **M5 收尾** | 多目标并发 + retest + FastAPI 后端（`vh server`，REST API 覆盖 scan/auth/report/trace）+ HTML 报告 + CI/CD 全绿 + 文档 | 3 目标并发互不干扰；GitHub Actions 集成测试通过；API 与 CLI 完成同一扫描语义一致 |

开发机制：

1. **竖切先行**：M1 打穿 CLI→授权→爬虫→检测→报告全层（每层最薄但真实连通）；此后每个里程碑在既有接缝上**加插件**而非改层。
2. **接口先行 + 契约测试**：六个接缝先定协议与契约测试，后填实现；接缝两边可并行开发。
3. **里程碑验收即架构回归测试**：M1 验"引擎不依赖 LLM"；M2 验"接入 agent 引擎零改动"；M4 验"可插拔"。加件时若动了已有层，视为架构回归，当场修。
4. **模块独立测试**：单测 mock 下层；DVWA 集成测试只验组装后真能打穿真实漏洞。

## 22. 目录结构（MVP）

```
vulnhound/
  pyproject.toml            # uv 管理
  src/vulnhound/
    cli/                    # typer 命令（thin，进程内调 service）
    api/                    # FastAPI 路由 + pydantic schema（vh server）
    service/                # 业务逻辑（CLI 与 FastAPI 共用）
    orchestrator/           # 状态机 + 调度器
    engine/                 # crawler / detectors / verifiers
    agents/                 # runtime + 四角色定义
    tools/                  # 内置工具
    mcp/                    # MCP client
    skills/                 # skill 系统
    auth/                   # AuthGuard + 授权清单
    vulndb/                 # YAML 漏洞库
    store/                  # SQLite 访问层
    report/                 # Jinja2 模板 + 渲染
  lab/                      # docker-compose DVWA 靶场
  tests/                    # 单测 + 集成
  .github/workflows/        # ci.yml / integration.yml / release
```

## 23. 文档地图（设计交付物索引）

图表全部为 **Markdown + Mermaid**（GitHub/VS Code 直接渲染），四张系统级图 + 每模块一张模块级 DFD，统一采用 DFD 范式图元（矩形=外部实体，圆角胶囊=加工 P#，圆柱=数据存储 D#，带标签箭头=数据流）：

| 位置 | 内容 |
|---|---|
| [docs/diagrams/](../../diagrams/) | 四张系统级图：DFD（L0 上下文 + L1 分解）、Scan 状态机、一次扫描完整生命周期、全链路时序 |
| [docs/modules/](../../modules/) | 13 个模块文档（cli/api/service/orchestrator/engine/agents/tools/mcp/skills/auth/vulndb/store/report），统一模板：职责边界/接口/模块级 DFD/数据契约/依赖/错误处理/测试要点/关联里程碑 |

## 24. 非目标（二期范围）

- 弱口令/表单暴力破解、Open Redirect、IDOR/越权、SSRF、存储型/DOM XSS 深度验证、浏览器级 XSS 渲染确认（headless）。
- Web UI 面板（FastAPI 后端 M5 已交付，面板本身二期）。
- MCP SSE/streamable HTTP transport、带审批的 bash 工具。
- WAF/CDN 指纹库、蜜罐识别专档（triage 阶段先做基础误报过滤）。
- 分布式扫描节点、非 HTTP 协议（端口/TCP 层）扫描。
