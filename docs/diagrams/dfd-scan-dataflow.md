# 数据流转图（标准模块化图：系统上下文 + 模块分解）

> 本页用**标准组件图/模块图**记法：方框 = 模块或外部系统，圆柱 = 数据存储，箭头标签 = 流动的数据/契约对象。每个图各用其标准记法（状态机/流程图/时序图见同目录其他页），不再统一 DFD。

## 图 A —— 系统上下文图（系统边界）

```mermaid
flowchart LR
    engineer["安全工程师<br/>（API / CI 调用方）"]
    system["VulnHound<br/>Web 漏洞扫描系统<br/>（FastAPI 后端）"]
    target["授权目标站点<br/>DVWA 靶场"]
    llm["LLM API<br/>OpenAI 兼容"]
    mcp["MCP Server<br/>外部工具源（可选）"]

    engineer -->|"POST /scans（目标+范围）<br/>POST /scans/{id}/approve（批准）"| system
    system -->|"202 + scan_id · 审批单（ApprovalView）<br/>报告 MD/HTML · trace 查询"| engineer
    system -->|"HTTP 探测 · payload · POC<br/>（经授权门卫 + 限速）"| target
    target -->|"页面 · 表单 · 参数 · 响应/延时/回显"| system
    system -->|"研判输入 / 叙事素材"| llm
    llm -->|"判定+理由（JSON）/ 叙事段落"| system
    system -->|"MCP 工具调用"| mcp
    mcp -->|"工具结果"| system
```

## 图 B —— 系统模块分解图（分层 + 模块间数据流）

```mermaid
flowchart TB
    engineer["安全工程师 / CI"]

    subgraph entry["入口层"]
        api["api · FastAPI<br/>REST 唯一入口"]
    end
    subgraph biz["业务层"]
        service["service<br/>业务用例编排"]
    end
    subgraph orch_layer["编排层"]
        orch["orchestrator<br/>状态机 + 多目标调度"]
    end
    subgraph capability["能力层"]
        engine["engine<br/>爬虫/检测器×7/验证器"]
        agents["agents<br/>Recon/Attack/Triage/Report"]
        tools["tools 工具池<br/>权限三档"]
        skills["skills<br/>开源 skill 挂载"]
        mcp["mcp client<br/>外部工具接入"]
        auth["auth · AuthGuard<br/>授权清单/限速/trace"]
        report["report<br/>Jinja2 MD/HTML"]
        vulndb["vulndb<br/>check YAML ×7"]
    end
    subgraph infra["基础层"]
        store[("store · SQLite<br/>授权清单 D1 · 扫描数据仓 D2")]
    end
    contracts["contracts 契约包<br/>跨模块类型 + 协议（零依赖，被所有人 import）"]

    engineer -->|"StartScanRequest / ApprovalDecision"| api
    api -->|"请求模型"| service
    service -->|"ScanEvent / 用例调用"| orch
    orch -->|"EngineTask（SiteMap/授权范围）"| engine
    orch -->|"AgentTask"| agents
    engine -->|"CandidateFinding / Verdict"| orch
    agents -->|"Recon/Triage/Report Output"| orch
    agents -->|"ToolCall"| tools
    tools -->|"ToolResult"| agents
    engine & tools -->|"OutboundRequest"| auth
    auth -->|"GuardDecision / 放行+限速"| engine & tools
    auth -->|"探测/payload/POC"| target2["授权目标站点"]
    agents -->|"研判/叙事"| llm2["LLM API"]
    mcp -->|"Tool 实例（同协议）"| tools
    skills -.->|"SkillMeta/Content"| agents
    vulndb -->|"CheckDef + payload 集"| engine
    orch & engine & agents & auth -.->|"契约行读写"| store
    store -->|"findings + 证据链"| report
    report -->|"报告"| engineer

    api & service & orch & engine & agents & tools & skills & mcp & auth & store & report & vulndb ==>|"import"| contracts
```

## 读图要点

1. **系统边界（图 A）**：人对系统的全部交互只有四个 API 动作（建扫描、批准、取报告、查 trace）；目标站点只被"经门卫的出站流"触碰。
2. **模块分解（图 B）**：分层单向依赖，箭头标签即跨模块流动的契约对象；`contracts` 被所有模块 import 而不依赖任何人（唯一允许的横向依赖）。
3. **出站唯一出口**：engine 与 tools 的所有请求都汇到 `auth`（AuthGuard），先落 http_trace 再发包。
4. **可插拔件**：`mcp`、`skills`、`llm`、`vulndb` 条目均可摘除，主链路不受影响（降级路径见模块文档）。
5. 时序细节（先落 trace、审批时点、重放）见[时序图](./scan-sequence.md)；状态生命周期见[状态机图](./state-machine.md)。
