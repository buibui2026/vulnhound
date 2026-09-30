# 一次扫描的完整生命周期图（DFD 范式）

> 用 DFD 标准图元表达的九步主链路：外部实体 → 加工 P1–P7 → 数据存储 D1/D2 → 交付。主链路数据流带步骤编号 ①–⑮；虚线 = 证据落库/读取。图元约定见 [DFD 图例](./dfd-scan-dataflow.md)。

```mermaid
flowchart LR
    %% ===== 外部实体 =====
    eng["安全工程师<br/>vh CLI / FastAPI / CI"]
    target["授权目标站点<br/>DVWA 靶场"]
    llm["LLM API<br/>OpenAI 兼容"]
    out["报告交付<br/>工程师 / CI 接收"]
    rejected["rejected 终态<br/>授权拒绝出口"]

    %% ===== 加工（主链路 P1–P7）=====
    p1(["P1 AuthGuard<br/>授权审批·限速·fail-closed"])
    p2(["P2 爬虫 Crawler<br/>同源爬取·入口采集"])
    p3(["P3 Recon Agent<br/>入口研判·登录会话"])
    p4(["P4 检测器 ×7<br/>payload 注入·规则匹配"])
    p5(["P5 验证器<br/>低影响 POC 复核"])
    p6(["P6 Triage Agent<br/>误报过滤·定级"])
    p7(["P7 Report Agent<br/>风险叙事 + Jinja2 渲染"])

    %% ===== 数据存储 =====
    d1[("D1 授权清单<br/>目标·检测项·有效期")]
    d2[("D2 扫描数据仓<br/>http_trace·finding·证据")]
    d0[("D0 漏洞库 vulndb<br/>7 类 check YAML")]

    %% ===== 主链路（编号数据流）=====
    eng -->|"① 启动命令（目标+范围）"| p1
    p1 -->|"② 审批单（检测项/有效期）"| eng
    eng -->|"③ 批准 y"| p1
    p1 -->|"④ 拒绝 n / CI fail-closed"| rejected
    p1 -->|"⑤ 授权清单写入"| d1
    p1 -->|"⑥ 放行目标（限速）"| p2
    p2 -->|"⑦ 同源探测请求"| target
    target -->|"⑧ 页面·表单·参数"| p2
    p2 -->|"⑨ SiteMap 入口集"| p3
    p3 -->|"⑩ 可测入口 + 登录会话"| p4
    d0 -->|"check 定义 + payload 集"| p4
    p4 -->|"⑪ 候选 finding（带证据）"| p5
    p5 -->|"⑫ 已验证 finding"| p6
    p6 -->|"⑬ 判定 + 理由（confirmed/FP）"| d2
    d2 -->|"⑭ confirmed + 证据链"| p7
    p7 -->|"⑮ 报告 MD/HTML"| out

    %% ===== 证据与智能环节数据流（虚线）=====
    p2 -.->|"入口 + trace 入库"| d2
    p4 -.->|"http_trace（先落库再发包）"| d2
    p5 -.->|"POC 证据"| d2
    p3 -.->|"SiteMap 研判"| llm
    llm -.->|"入口方案（JSON）"| p3
    p6 -.->|"基线对比"| llm
    llm -.->|"判定+理由"| p6
    p7 -.->|"报告素材"| llm
    llm -.->|"叙事段落"| p7

    classDef terminal fill:#fdecea,stroke:#c0392b
    class rejected terminal
```

## 读图要点

1. **九步主链路**（①–⑮ 数据流）：启动 → 审批 → 放行 → 爬取 → Recon 研判 → 检测 → 验证 → 研判定级 → 报告交付。实线 = 主链路，虚线 = 证据落库与 LLM 交互。
2. **授权先于一切**：P1 是第一个加工，拒绝流（④）直出终态，CI 模式无交互直接 fail-closed。
3. **智能只在三处**：P3 Recon / P6 Triage / P7 Report（均与 LLM 有虚线交互）。拔掉 LLM，P2/P4/P5 主链路照常走通（P6 降级为全部 needs_review，P7 降级纯模板）。
4. **证据链完整**：每个加工的证据都落 D2，报告（⑭ 读取）可溯源到单条 http_trace。
5. 命令层（CLI / FastAPI）只出现在 ①②③ 与 ⑮ —— 两个薄前端共享同一 service 层。
