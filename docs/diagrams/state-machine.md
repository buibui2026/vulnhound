# Scan 状态流转图（DFD 范式）

> 状态机的流转关系，用 DFD 标准图元表达：**状态 = 加工**（圆角胶囊，scan 在该状态下的处理内容），**触发事件 = 数据流标签**，**状态/轨迹 = 数据存储**，**事件源与结果接收方 = 外部实体**。图元约定见 [DFD 图例](./dfd-scan-dataflow.md)。

```mermaid
flowchart LR
    %% ===== 外部实体（事件源 / 结果接收方）=====
    eng["安全工程师<br/>vh CLI / FastAPI"]
    ci["CI / CD（--ci 模式）<br/>外部实体"]

    %% ===== 状态 = 加工 =====
    created(["created<br/>建扫描记录"])
    awaiting(["awaiting_approval<br/>human-in-loop 审批卡点"])
    authorized(["authorized<br/>授权通过·待调度"])
    running(["running<br/>phase: recon→crawl→analyze<br/>→detect→verify→triage→report"])
    paused(["paused<br/>断点已保存"])
    failed(["failed<br/>保留异常上下文"])
    completed(["completed 终态<br/>报告已产出"])
    retesting(["retesting<br/>重放 POC 修复复测"])

    %% ===== 终态出口 = 外部实体 =====
    report_out["报告交付<br/>MD / HTML"]
    rejected_out["rejected 终态<br/>未授权 / CI fail-closed"]
    cancelled_out["cancelled 终态<br/>人工取消"]

    %% ===== 数据存储 =====
    authlist[("D1 授权清单")]
    scans[("D2 scans<br/>state + phase")]
    events[("D2 scan_events<br/>迁移轨迹")]

    %% ===== 状态流转（标签 = 触发事件）=====
    eng -->|"scan start"| created
    created -->|"查 D1 未命中"| awaiting
    awaiting -->|"批准 y"| authorized
    awaiting -->|"拒绝 n"| rejected_out
    ci -.->|"未授权·不交互"| rejected_out
    authorized -->|"调度启动"| running
    running -->|"报告产出"| completed
    completed -->|"vh scan retest"| retesting
    retesting -->|"复测完成"| completed
    running -->|"pause / 崩溃重启"| paused
    paused -->|"resume·回断点"| running
    running -->|"阶段异常"| failed
    failed -->|"从断点重试"| running
    failed -->|"cancel"| cancelled_out
    completed -->|"报告文件"| report_out

    %% ===== 状态与存储的数据流 =====
    awaiting -.->|"读取授权"| authlist
    awaiting -.->|"批准后写入"| authlist
    created -.->|"scan 记录"| scans
    running -.->|"phase 推进更新"| scans
    created & awaiting & authorized & running & paused & failed & completed & retesting -.->|"每次迁移落事件<br/>（时间戳+触发者）"| events

    classDef terminal fill:#fdecea,stroke:#c0392b
    class completed,rejected_out,cancelled_out terminal
```

## 状态说明

| 状态 | 含义 | 可否恢复 |
|---|---|---|
| `created` | 扫描记录已建 | — |
| `awaiting_approval` | 等待人工授权审批（CI 模式不交互，直接 rejected） | 批准后继续 |
| `rejected` | 授权被拒，终态 | 否 |
| `authorized` | 授权通过，待调度 | 是 |
| `running` | 执行中，`scan.phase` 记录进度 | 是（断点恢复） |
| `paused` | 人工暂停或崩溃后置位 | 是（resume 回断点） |
| `failed` | 异常退出，保留上下文 | 是（从断点重试） |
| `cancelled` | 人工取消，终态 | 否 |
| `completed` | 报告已产出，终态 | 复测可再进入 `retesting` |
| `retesting` | 对历史 confirmed 重放 POC | 完成后回 `completed` |

## 不变量（Orchestrator 硬编码）

- **A**：任何出站请求必须发生在 `authorized` 及之后的状态（AuthGuard 强制，fail-closed）。
- **B**：状态迁移只由 Orchestrator 执行，事务内落 `scan_events`（时间戳 + from→to + phase + 触发者）——即图中每个状态到 `scan_events` 的虚线流。
- **C**：每条 finding 必须挂 evidence 证据链，无证据不进报告。
- **D**：先落 http_trace 再发包，零遗漏。
- 设计决定：顶级状态少而硬；**加检测器/加 agent 环节只加 phase，不改状态机**；断点恢复统一为"回到 scan.phase 记录的位置"。
