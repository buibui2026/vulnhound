# 模块文档索引

> **先读 [boundaries.md](./boundaries.md)：模块职责与边界矩阵**（做什么/不做什么归谁/允许 import 谁/契约面/并行工作流归属）+ 唯一归属表 + 边界五律。它是并行开发的执行依据，本索引是其展开。

每个模块一份文档，统一模板：职责边界 / 接口 / 模块数据流图（标准流程图记法）/ 数据契约 / 依赖 / 错误处理 / 测试要点 / 关联里程碑。

| # | 模块 | 一句话职责 | 关键接缝 |
|---|---|---|---|
| 01 | [api](./01-api.md) | FastAPI 后端：REST 唯一入口（含审批端点） | → service |
| 02 | [service](./02-service.md) | 业务用例编排（api 的地基，未来 Web 面板复用） | → orchestrator/auth/store |
| 03 | [orchestrator](./03-orchestrator.md) | 状态机 + 多目标调度，唯一汇合引擎与 agent | 状态机不变量 |
| 04 | [engine](./04-engine.md) | 爬虫 / 检测器 ×7 / 验证器（确定性核心） | Detector/Verifier 协议 |
| 05 | [agents](./05-agents.md) | Agent runtime + 四角色（LLM 智能环节） | LLMClient/角色 JSON |
| 06 | [tools](./06-tools.md) | 工具协议层：内置+MCP 同池，权限三档 | Tool 协议 |
| 07 | [mcp](./07-mcp.md) | MCP client：外部工具源挂载（stdio） | 信任边界 |
| 08 | [skills](./08-skills.md) | SKILL.md 兼容 skill 系统，按需注入 | load_skill |
| 09 | [auth](./09-auth.md) | AuthGuard 唯一出站口 + 授权清单（fail-closed） | 不变量 A/D |
| 10 | [vulndb](./10-vulndb.md) | 漏洞库：check YAML 与引擎绑定 | CheckDef |
| 11 | [store](./11-store.md) | SQLite 存储层（8 表 + trace 体系） | Store 接口 |
| 12 | [report](./12-report.md) | 报告组装与 Jinja2 渲染（MD/HTML） | 数据与模板分离 |

> 依赖方向规则与六个接缝见[主设计文档](../superpowers/specs/2026-09-30-vulnhound-design.md)第 4 节；契约定义见 [docs/contracts/](../contracts/)。系统级四张图见 [docs/diagrams/](../diagrams/)。
