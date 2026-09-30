# 一次完整扫描的全链路时序图（DFD 范式）

> 用 DFD 标准图元表达时序：参与者中**系统内部组件 = 加工（圆角）**、**人与外部系统 = 外部实体（矩形）**、**SQLite = 数据存储（圆柱）**；每条数据流带时序编号 ①–㉖，按编号读即得完整时间线。图元约定见 [DFD 图例](./dfd-scan-dataflow.md)。

```mermaid
flowchart LR
    %% ===== 外部实体 =====
    eng["安全工程师<br/>human-in-loop"]
    target["目标站点<br/>DVWA"]
    llm["LLM API<br/>OpenAI 兼容"]

    %% ===== 加工（系统内部组件）=====
    cli(["CLI / FastAPI<br/>入口层"])
    orch(["Orchestrator<br/>状态机·phase 驱动"])
    guard(["AuthGuard<br/>授权+限速+trace 前置"])
    engine(["Scan Engine<br/>爬虫/检测/验证"])
    agent(["Agent Runtime<br/>Recon/Triage/Report"])

    %% ===== 数据存储 =====
    d1[("D1 授权清单")]
    d2[("D2 SQLite<br/>trace·finding")]

    %% ===== ① 授权定界 =====
    eng -->|"① vh scan start --target"| cli
    cli -->|"② 创建 scan（created）"| orch
    orch -->|"③ 查授权清单"| guard
    guard -->|"④ 审批单（目标/范围/检测项）"| eng
    eng -->|"⑤ 批准 y"| guard
    guard -->|"⑥ 授权写入（含检测项白名单）"| d1
    guard -->|"⑦ 授权通过（authorized）"| orch

    %% ===== ② 入口发现 =====
    orch -->|"⑧ phase: crawl"| engine
    engine -->|"⑨ 出站请求"| guard
    guard -.->|"⑩ 先落 http_trace（零遗漏）"| d2
    guard -->|"⑪ 同源探测（限速）"| target
    target -->|"⑫ 页面·表单·参数"| engine
    engine -.->|"⑬ SiteMap+trace 入库"| d2
    orch -->|"⑭ phase: analyze（Recon）"| agent
    agent -->|"⑮ SiteMap 研判"| llm
    llm -->|"⑯ 可测入口+登录方案（JSON）"| agent

    %% ===== ③ 检测与验证 =====
    orch -->|"⑰ phase: detect+verify"| engine
    engine -->|"⑱ payload 注入（经门禁）"| target
    target -->|"⑲ 响应/延时/回显"| engine
    engine -->|"⑳ 低影响 POC 复核"| target
    engine -.->|"㉑ 候选+已验证 finding（带证据）"| d2

    %% ===== ④ 研判与报告 =====
    orch -->|"㉒ phase: triage（Triage）"| agent
    agent -->|"㉓ 候选+基线对比"| llm
    llm -->|"㉔ confirmed/FP + 理由"| agent
    agent -.->|"㉕ 判定+理由落库"| d2
    orch -->|"㉖ phase: report（Report）"| agent
    agent -->|"㉗ findings 叙事"| llm
    llm -->|"㉘ 风险叙事段落"| agent
    agent -->|"㉙ 报告数据"| cli
    cli -->|"㉚ 报告 MD/HTML（completed）<br/>证据链·复现步骤·修复建议"| eng
```

## 四段时序（按编号读）

| 段 | 编号 | 内容 |
|---|---|---|
| ① 授权定界 | ①–⑦ | human-in-loop 审批：查清单 → 审批单 → 批准落 D1 → 放行 |
| ② 入口发现 | ⑧–⑯ | 爬虫同源采集（先落 trace 再发包）+ Recon 研判建立可测入口 |
| ③ 检测与验证 | ⑰–㉑ | payload 注入 + 低影响 POC 复核，证据落 D2 |
| ④ 研判与报告 | ㉒–㉚ | Triage 定级 → Report 叙事 → 报告交付（completed） |

## 读图要点

1. **CLI/FastAPI 只在首尾出现**（①② 与 ㉙㉚）：中间全部由 Orchestrator 按 phase 驱动 —— 未来 API server 复用同一 service 层，时序不变。
2. **安全不变量的位置**：审批（④⑤⑥）发生在任何探测之前；出站必经 AuthGuard 且先落 trace 再发包（⑨⑩）；限速贯穿所有指向目标的调用（⑪⑱⑳）。
3. **LLM 交互只有四处**（⑮⑯ ㉓㉔ ㉗㉘ + Recon 返回），全部可降级：LLM 失败重试 2 次后走降级路径，主链路不阻塞。
4. **每次 LLM 调用记入 agent_traces**（消息摘要、工具调用序列、token 消耗），误报可归因。
5. 复测（retest）：completed 后对 confirmed findings 重放 ⑳ 的 POC 步骤，产出修复结论。
