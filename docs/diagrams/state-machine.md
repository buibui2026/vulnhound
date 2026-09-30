# Scan 状态流转图（标准状态机图）

> 状态流转的合适图型就是**标准状态机图**（UML state diagram）：圆角状态节点、事件标注迁移、起点/终点。状态是状态，加工是加工——不再借用 DFD 图元。

```mermaid
stateDiagram-v2
    [*] --> created : POST /scans

    created --> awaiting_approval : 查授权清单未命中
    created --> authorized : 清单内目标（审批检查即时通过）
    awaiting_approval --> authorized : POST /scans/{id}/approve
    awaiting_approval --> rejected : 拒绝 / CI 模式 fail-closed

    authorized --> running : 调度启动（TargetScheduler）

    running --> running : phase_done（recon→…→report 逐段推进）
    running --> completed : phase_done（report 完成）
    completed --> retesting : POST /scans/{id}/retest
    retesting --> completed : 复测完成 · 回终态

    running --> paused : pause / 进程崩溃重启
    paused --> running : resume · 回到 scan.phase 断点

    running --> failed : 阶段异常（保留上下文）
    failed --> running : retry · 从断点重试
    failed --> cancelled : cancel

    completed --> [*]
    rejected --> [*]
    cancelled --> [*]

    note right of running
        phase 子字段（顺序推进）：
        recon → crawl → analyze
        → detect → verify → triage → report
    end note

    note right of awaiting_approval
        human-in-loop 卡点：
        审批单经 API 展示
        （目标/范围/检测项/有效期）
    end note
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
- **B**：状态迁移只由 Orchestrator 执行（内部调 `contracts.next_state()` 纯函数迁移表），事务内落 `scan_events`（时间戳 + from→to + phase + 触发者）。
- **C**：每条 finding 必须挂 evidence 证据链，无证据不进报告。
- **D**：先落 http_trace 再发包，零遗漏。
- 设计决定：顶级状态少而硬；**加检测器/加 agent 环节只加 phase，不改状态机**；断点恢复统一为"回到 scan.phase 记录的位置"。
