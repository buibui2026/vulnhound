# 一次扫描的完整生命周期图（标准流程图）

> 用**标准流程图**记法：圆角起止、矩形步骤、菱形判断（审批）、圆柱数据库。九步主链路 + 证据落库（虚线）。

```mermaid
flowchart TD
    subgraph entry["入口层（FastAPI）"]
        start(["POST /scans"])
        report_out(["报告交付<br/>MD/HTML"])
    end

    approval{"AuthGuard 授权审批<br/>human-in-loop"}
    exit_rejected(["rejected 终态"])

    subgraph engine["扫描引擎（确定性，可复现）"]
        crawl["爬虫 · 入口发现<br/>URL/表单/参数/上传点"]
        detect["检测器 ×7<br/>payload 注入（经门卫+限速）"]
        verify["验证器 Verifier<br/>低影响 POC 复核"]
    end

    subgraph agents["Agent 智能层（LLM，可拔）"]
        recon["Recon Agent<br/>入口研判 · 登录会话"]
        triage["Triage Agent<br/>误报过滤 · 定级"]
        report_agent["Report Agent<br/>风险叙事"]
    end

    db[("SQLite<br/>http_trace · finding · 证据")]

    start -->|"启动"| approval
    approval -->|"拒绝（CI fail-closed）"| exit_rejected
    approval -->|"授权放行（写授权清单）"| crawl
    crawl -->|"SiteMap"| recon
    crawl -.->|"入口+trace 入库"| db
    recon -->|"可测入口 + 会话"| detect
    detect -->|"候选 finding（带证据）"| verify
    detect -.->|"http_trace（先落库再发包）"| db
    verify -->|"已验证 finding"| triage
    triage -->|"判定 + 理由"| db
    db -.->|"confirmed + 证据链"| report_agent
    triage -->|"研判结论"| report_agent
    report_agent -->|"Jinja2 渲染"| report_out

    classDef terminal fill:#fdecea,stroke:#c0392b
    class exit_rejected terminal
```

## 读图要点

1. **九步主链路**：启动 → 审批 → 爬虫 → Recon → 检测 → 验证 → 研判 → 叙事 → 报告。实线 = 主链路，虚线 = 证据落库/读取。
2. **授权先于一切**：审批是主链路上唯一的判断菱形，位于爬虫之前；CI 模式无交互直接走拒绝分支（fail-closed）。
3. **智能只在三处**：Recon（入口研判）、Triage（误报过滤）、Report（叙事）。拔掉 Agent 层，引擎主链路仍走通（Triage 降级为全部 needs_review，Report 降级为纯模板）。
4. **每个环节的证据都写入数据层**，报告可溯源到单条 http_trace。
5. 入口层只有 FastAPI（REST API）；人对系统的动作即建扫描、批准、取报告。
