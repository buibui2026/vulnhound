# 数据流转图（DFD）

> VulnHound 扫描数据流转，采用标准 DFD 范式。本仓库所有图（状态流转/生命周期/时序/模块图）共用这套图元约定。

**图例（DFD 图元约定，全文档通用）**

| 图元 | Mermaid 形状 | 含义 |
|---|---|---|
| 外部实体 | 矩形 `["…"]` | 数据的源头/终点（人、外部系统）；状态流转图中也用于终态出口 |
| 加工（进程） | 圆角胶囊 `(["…"])` | 对数据的变换处理，编号 P1…P7；状态流转图中状态亦用加工表达 |
| 数据存储 | 圆柱 `[("…")]` | 落库的数据集合，编号 D0…D2 |
| 数据流 | 带标签箭头 | 箭头标签命名流动的**数据资产或触发事件**，而非泛化动作；虚线 = 证据/次要流 |

---

## Level 0 —— 上下文图（系统边界）

```mermaid
flowchart LR
    engineer["安全工程师<br/>vh CLI / FastAPI / CI"]
    system(["VulnHound<br/>Web 漏洞扫描系统"])
    target["授权目标站点<br/>DVWA 靶场"]
    llm["LLM API<br/>OpenAI 兼容"]
    mcp["MCP Server<br/>外部工具源（可选）"]

    engineer -->|"启动命令（目标+范围）/ 批准 y"| system
    system -->|"审批单（检测项/有效期）/ 报告 MD+HTML / trace 查询"| engineer
    system -->|"HTTP 探测 · payload · POC（经授权门禁+限速）"| target
    target -->|"页面 · 表单 · 参数 · 响应/延时/回显"| system
    system -->|"研判输入 / 叙事素材"| llm
    llm -->|"判定+理由（JSON）/ 叙事段落"| system
    system -->|"MCP 工具调用"| mcp
    mcp -->|"工具结果"| system
```

---

## Level 1 —— 系统分解（加工 P1–P7 / 存储 D0–D2）

```mermaid
flowchart LR
    %% ===== 外部实体 =====
    engineer["安全工程师<br/>vh CLI / FastAPI / CI"]
    target["授权目标站点<br/>DVWA 靶场"]
    llm["LLM API"]
    mcp["MCP Server<br/>（可选）"]

    %% ===== 授权与采集 =====
    p1(["P1 AuthGuard<br/>授权·限速·fail-closed"])
    d1[("D1 授权清单<br/>目标·检测项·有效期")]
    p2(["P2 爬虫 Crawler<br/>同源爬取·入口采集"])

    %% ===== 研判与检测 =====
    p3(["P3 Recon Agent<br/>入口研判·登录会话"])
    d0[("D0 漏洞库 vulndb<br/>7 类 check YAML")]
    p4(["P4 检测器 ×7<br/>payload 注入·规则匹配"])
    p5(["P5 验证器<br/>低影响 POC 复核"])

    %% ===== 定级与交付 =====
    p6(["P6 Triage Agent<br/>误报过滤·定级"])
    d2[("D2 扫描数据仓<br/>trace·finding·证据")]
    p7(["P7 Report Agent<br/>叙事 + Jinja2 渲染"])
    report_out["报告交付<br/>工程师 / CI 接收"]

    %% ===== 数据流 =====
    engineer -->|"启动命令（目标+范围）"| p1
    p1 -->|"审批单（检测项/有效期）"| engineer
    engineer -->|"批准 y / 拒绝 n"| p1
    p1 -->|"授权清单写入"| d1
    p1 -->|"放行目标（限速）"| p2

    p2 -->|"同源探测请求"| target
    target -->|"页面·表单·参数"| p2
    p2 -->|"SiteMap 入口集"| p3
    p3 -->|"可测入口 + 登录会话"| p4

    d0 -->|"check 定义 + payload 集"| p4
    p4 -->|"候选 finding（带证据）"| p5
    p5 -->|"已验证 finding"| p6

    p6 -->|"候选 + 基线对比"| llm
    llm -->|"判定 + 理由（JSON）"| p6
    p6 -->|"MCP 工具调用"| mcp
    mcp -->|"工具结果"| p6

    p6 -->|"confirmed + 判定理由"| d2
    d2 -->|"findings + 证据链"| p7
    p7 -->|"报告 MD/HTML"| report_out

    %% ===== 次要流（虚线）=====
    p3 <-.->|"SiteMap 研判 / 入口方案"| llm
    p2 -.->|"入口+trace 入库"| d2
    p4 -.->|"http_trace（先落库再发包）"| d2
```

---

## 读图要点

1. **主数据通路**：启动命令 → SiteMap 入口集 → 可测入口 → 候选 finding → 已验证 finding → confirmed → 报告 —— 数据从左到右，标签全是数据资产名。
2. **授权边界**：所有指向目标站点的数据流（探测/payload/POC）必经 P1 放行；fail-closed；授权记录独立落 D1。
3. **payload 与目标的 HTTP 往返细节**（请求/响应时序、重放、限速行为）抽象在 DFD 之外，见[时序图](./scan-sequence.md)。
4. **可插拔件**：LLM 与 MCP 是外部可选实体 —— 拔掉后 P4/P5 照常工作，P6 降级为全部 `needs_review`。
5. **不变量 D**：无 http_trace 记录的请求不允许发出（先落 D2 再发包，零遗漏）。
