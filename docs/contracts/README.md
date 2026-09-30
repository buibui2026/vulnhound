# 接口契约与模块解耦（contracts）

> 解耦的机制化落地：**跨模块只传契约对象、只调契约协议**。契约集中在 `src/vulnhound/contracts/` 包（零依赖，依赖图最底层），任何模块可 import 它，它不 import 任何业务模块。

## 1. 解耦架构图（DFD 范式）

模块 = 加工（圆角），契约包 = 共享数据定义（存储），边标签 = 流动的**契约类型名**。图中只画**允许**的依赖；禁止边见下表。

```mermaid
flowchart TB
    eng["安全工程师（外部实体）"]

    subgraph L1["入口层"]
        cli(["cli"])
        api(["api · FastAPI"])
    end
    subgraph L2["业务层"]
        service(["service"])
    end
    subgraph L3["编排层"]
        orch(["orchestrator<br/>状态机+调度"])
    end
    subgraph L4["能力层"]
        engine(["engine<br/>爬虫/检测/验证"])
        agents(["agents<br/>四角色"])
        tools(["tools 工具池"])
        skills(["skills"])
        mcp(["mcp"])
        auth(["auth · AuthGuard"])
        report(["report"])
    end
    subgraph L5["基础层"]
        store(["store · SQLite"])
    end
    subgraph L0["契约层（零依赖，所有人可 import）"]
        contracts[("contracts 包<br/>数据类型 + Protocol + 异常")]
    end

    eng -->|"StartScanRequest"| cli & api
    cli & api -->|"StartScanRequest"| service
    service -->|"ScanRef / ScanSnapshot"| cli & api
    service -->|"ScanEvent"| orch
    orch -->|"EngineTask(SiteMap/授权范围)"| engine
    engine -->|"CandidateFinding / Verdict"| orch
    orch -->|"AgentTask"| agents
    agents -->|"ReconOutput / TriageOutput / ReportOutput"| orch
    agents -->|"ToolCall(args)"| tools
    tools -->|"ToolResult"| agents
    engine & tools -->|"OutboundRequest"| auth
    auth -->|"GuardDecision"| engine & tools
    orch & engine & agents & auth & service -.->|"读写契约行"| store
    skills -.->|"SkillMeta / SkillContent"| agents
    mcp -.->|"Tool 协议实例"| tools
    store & report -.->|"Finding + Evidence"| report

    cli & api & service & orch & engine & agents & tools & skills & mcp & auth & store & report ==>|"import 契约"| contracts
```

## 2. 依赖规则（import-linter 在 CI 强制）

```
允许：任何模块 → contracts（唯一的"横向"依赖，因为它是数据定义不是加工）
允许：cli/api → service → orchestrator → engine/agents → tools → auth → store
禁止：engine ──import──> agents（及反向）        ← 两个子系统只经 orchestrator 汇合
禁止：下层 import 上层（store 不知道 service 存在）
禁止：绕过 contracts 定义跨模块传输类型（PR 审查 + lint 规则）
禁止：绕过 auth 发出站请求（AuthGuard 是唯一出口，负向测试保证）
```

**解耦验收标准（可执行）**：① `import-linter` 零违规；② 删除 `agents/`、`mcp/`、`skills/` 任一目录，引擎主链路测试仍绿；③ 每个接缝的任意实现通过同一份契约测试套件。

## 3. 六个接缝 → 契约文档索引

| 接缝 | 契约文档 | 核心协议 | 流动的契约类型 |
|---|---|---|---|
| 检测器 | [02-seam-protocols.md](./02-seam-protocols.md) §1 | `Detector` | `Entry / BaselineResponse / CandidateFinding` |
| 验证器 | 同上 §2 | `Verifier` | `CandidateFinding / Verdict` |
| 工具 | 同上 §3 | `Tool` | `ToolCall / ToolResult / ToolCtx` |
| LLM | 同上 §4 | `LLMClient` | `LLMMessage / LLMResponse` |
| 存储 | 同上 §5 | `Store` | `ScanRow / HttpTraceRow / Finding …` |
| 出站门卫 | 同上 §6 | `GateKeeper` | `OutboundRequest / GuardDecision` |
| 状态机 | 同上 §7 | `next_state`（纯函数迁移表） | `ScanState / ScanEvent` |

- 全部跨模块数据类型字段定义：[01-data-contracts.md](./01-data-contracts.md)
- 四角色的输入/输出 JSON schema：[03-agent-io-schemas.md](./03-agent-io-schemas.md)
- CLI / FastAPI 共用的请求响应与退出码/HTTP 映射：[04-service-api.md](./04-service-api.md)

## 4. 契约变更纪律

1. 契约即接口：改契约 = 破坏性变更，PR 必须同时改 ①contracts 包 ②对应契约文档 ③双方契约测试。
2. 每个接缝一份**共享契约测试套件**（`tests/contracts/`），实现方继承跑通才算实现完成——"接口先行，契约对拍"。
3. 新增可插拔件（检测器/工具/角色/MCP）只允许通过契约接入，不允许新增跨模块 import。
