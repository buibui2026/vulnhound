# 模块文档索引

> **先读 [boundaries.md](./boundaries.md)：模块职责与边界矩阵**（做什么/不做什么归谁/允许 import 谁/契约面/并行工作流归属）+ 唯一归属表 + 边界五律。它是并行开发的执行依据，本索引是其展开。

每个模块一份文档，统一模板：职责边界 / 接口 / 模块级 DFD（Mermaid）/ 数据契约 / 依赖 / 错误处理 / 测试要点 / 关联里程碑。

| # | 模块 | 一句话职责 | 关键接缝 |
|---|---|---|---|
| 01 | [cli](./01-cli.md) | Thin 命令层：解析参数、调 service、终端渲染 | → service |
| 02 | [api](./02-api.md) | FastAPI 后端：REST 暴露 service（vh server） | → service |
| 03 | [service](./03-service.md) | 业务用例编排，CLI/API 共同地基 | → orchestrator/auth/store |
| 04 | [orchestrator](./04-orchestrator.md) | 状态机 + 多目标调度，唯一汇合引擎与 agent | 状态机不变量 |
| 05 | [engine](./05-engine.md) | 爬虫 / 检测器 ×7 / 验证器（确定性核心） | Detector/Verifier 协议 |
| 06 | [agents](./06-agents.md) | Agent runtime + 四角色（LLM 智能环节） | LLMClient/角色 JSON |
| 07 | [tools](./07-tools.md) | 工具协议层：内置+MCP 同池，权限三档 | Tool 协议 |
| 08 | [mcp](./08-mcp.md) | MCP client：外部工具源挂载（stdio） | 信任边界 |
| 09 | [skills](./09-skills.md) | SKILL.md 兼容 skill 系统，按需注入 | load_skill |
| 10 | [auth](./10-auth.md) | AuthGuard 唯一出站口 + 授权清单（fail-closed） | 不变量 A/D |
| 11 | [vulndb](./11-vulndb.md) | 漏洞库：check YAML 与引擎绑定 | CheckDef |
| 12 | [store](./12-store.md) | SQLite 存储层（8 表 + trace 体系） | Store 接口 |
| 13 | [report](./13-report.md) | 报告组装与 Jinja2 渲染（MD/HTML） | 数据与模板分离 |

> 依赖方向规则与六大接缝见[主设计文档](../superpowers/specs/2026-09-30-vulnhound-design.md)第 4 节。系统级四张图见 [docs/diagrams/](../diagrams/)。
