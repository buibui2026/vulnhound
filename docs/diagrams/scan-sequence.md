# 一次完整扫描的全链路时序图（标准时序图）

> 用**标准时序图**（UML sequence diagram）：参与者生命线、按时间向下的消息、alt/loop 分支块。四段：授权定界 → 入口发现 → 检测与验证 → 研判与报告。

```mermaid
sequenceDiagram
    autonumber
    participant E as 安全工程师
    participant C as FastAPI 后端
    participant O as Orchestrator<br/>(状态机)
    participant G as AuthGuard
    participant N as Scan Engine<br/>(爬虫/检测/验证)
    participant A as Agent Runtime<br/>(Recon/Triage/Report)
    participant L as LLM API
    participant T as 目标站点<br/>(DVWA)
    participant S as SQLite<br/>(trace·finding)

    rect rgb(235, 244, 255)
    note over E,S : ① 授权定界
    E->>C : POST /scans {targets, checks?}
    C->>O : 创建 scan（created）
    O->>G : 查授权清单
    alt 未命中授权清单
        G-->>C : 审批单 ApprovalView（目标/范围/检测项/有效期）
        C-->>E : 202 + scan_id（awaiting_approval）
        E->>C : POST /scans/{id}/approve（批准 y）
        C->>G : 写入授权清单（含检测项白名单）
    else 清单内目标
        Note over G : 审批检查即时通过
    end
    G-->>O : 授权通过（authorized）
    end

    rect rgb(232, 245, 233)
    note over E,S : ② 入口发现
    O->>N : phase: crawl
    N->>G : 出站请求
    Note over G : 先落 http_trace 再放行 + 限速
    G->>T : 同源探测（限速）
    T-->>N : 页面 · 表单 · 参数
    N->>S : SiteMap + trace 入库
    O->>A : phase: analyze（Recon）
    A->>L : SiteMap 研判
    L-->>A : 可测入口 + 登录会话方案（JSON）
    end

    rect rgb(255, 246, 232)
    note over E,S : ③ 检测与验证
    O->>N : phase: detect + verify
    loop 每个入口 × 每个授权检测项
        N->>T : payload 注入（经 AuthGuard）
        T-->>N : 响应 / 延时 / 回显
        N->>T : 低影响 POC 复核
    end
    N->>S : 候选 + 已验证 finding（带证据）
    end

    rect rgb(245, 235, 250)
    note over E,S : ④ 研判与报告
    O->>A : phase: triage（Triage）
    A->>L : 候选 + 基线对比
    L-->>A : confirmed / false_positive + 理由（JSON）
    A->>S : 判定 + 理由落库
    O->>A : phase: report（Report）
    A->>L : findings 叙事
    L-->>A : 风险叙事段落
    A-->>C : 报告数据
    C-->>E : GET /scans/{id}/report（completed）<br/>证据链 · 复现步骤 · 修复建议
    end
```

## 读图要点

1. **FastAPI 只在首尾出现**（①② 与 ④ 末）：中间全部由 Orchestrator 按 phase 驱动，service/api 换实现不影响时序。
2. **安全不变量的位置**：审批（① alt 块）发生在任何探测之前；出站必经 AuthGuard 且先落 trace 再发包（②③）；限速贯穿所有指向目标的调用。
3. **LLM 交互只有三组**（Recon 研判 / Triage 判定 / Report 叙事），全部可降级：LLM 失败重试 2 次后走降级路径，主链路不阻塞。
4. **每次 LLM 调用记入 agent_traces**（消息摘要、工具调用序列、token 消耗），误报可归因。
5. 复测（retest）：completed 后对 confirmed findings 重放 ③ 中的 POC 步骤，产出修复结论。
