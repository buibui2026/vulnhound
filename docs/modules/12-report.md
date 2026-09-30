# report — 报告生成

> 数据与模板分离：findings 数据 + Jinja2 模板 → Markdown / HTML。LLM 只提供叙事段落，不参与渲染。

## 职责边界

- **做**：报告数据组装（findings+证据+trace 索引+未授权检测项清单）、Jinja2 模板渲染（MD 默认 / HTML 可选）、`GET /scans/{id}/report?refresh=true` 重渲染、retest 结论并入。
- **不做**：风险研判（Triage 的）、叙事生成（Report Agent 的——本模块消费其输出，LLM 不可用时走纯模板）。

## 报告结构

1. **概览**：目标、时间窗、请求数、风险分布（按 severity）。
2. **风险总览表**：confirmed 列表（severity 排序）。
3. **每漏洞详情**（每条 finding）：
   - 证据（请求/响应摘要，来自 evidence 表）
   - 复现步骤（POC 步骤）
   - CWE / severity / 参考链接（来自 vulndb）
   - 修复建议（vulndb remediation + Report Agent 叙事）
   - 判定理由（Triage Agent 结论，可溯源 http_trace）
4. **附录**：未授权未执行的检测项（透明性）、needs_review 清单、完整 trace 索引。

## 模块 DFD

```mermaid
flowchart LR
    db[("store: findings·evidence·trace")] -->|"confirmed+证据链"| assembler(["数据组装器"])
    vulndb(["vulndb"]) -->|"severity/CWE/修复建议/参考"| assembler
    narr(["Report Agent 叙事<br/>(LLM，可降级为空)"]) -->|"风险叙事段落"| assembler
    assembler -->|"模板上下文"| render(["Jinja2 渲染<br/>MD / HTML"])
    render --> out[".vh/reports/scan-&lt;id&gt;.md / .html"]
```


> 本模块涉及的完整契约定义见 docs/contracts/01-data-contracts.md（Finding/Evidence）。

## 数据契约

- 输入：scan_id（从 store 取数）+ ReportContext（叙事段落可选）。
- 输出：`.vh/reports/scan-<id>.md`（默认）与 `.html`（证据可折叠）。

## 依赖

- 依赖：`store`（读）、`vulndb`（文案）。
- 被依赖：`service`（gen 用例）。**不依赖 agents**——叙事是数据不是依赖。

## 错误处理

模板渲染失败保留原始数据 JSON 落盘（报告永不丢数据）；叙事缺失自动回退纯模板段落并标注"本段无 AI 叙事"；HTML 转义所有用户/目标来源内容（防报告 XSS）。

## 测试要点

- 金样渲染测试（固定 findings fixture → 快照对比）；无叙事降级路径；HTML 转义安全测试；未授权检测项出现在附录的断言。

## 关联里程碑

M1（Markdown v1）、M5（HTML + retest 结论并入）。
