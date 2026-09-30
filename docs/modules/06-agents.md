# agents — Agent Runtime 与四角色

> 轻量 agent loop：LLM + 工具调用 + 上下文管理。"多个 agent" = 不同配置的实例（system prompt + 工具白名单 + skill 挂载 + 权限等级 + 预算）。

## 职责边界

- **做**：AgentSession 循环、LLMClient（OpenAI 兼容）、角色定义、结构化输出（JSON schema 强制）、预算熔断与降级、agent_traces 记录。
- **不做**：决定何时调用自己（orchestrator 的）、直接发包（必须经 tools → AuthGuard）、扫描规则（engine 的）。

## 核心循环

```
AgentSession.run(task):
  loop:
    messages + tools(schema) → LLM (chat.completions, OpenAI 兼容)
    ├─ tool_calls → 校验权限标签 → 执行（出站必经 AuthGuard）→ 结果回填 → 继续
    └─ 文本输出 → 解析 JSON（schema 校验，失败重试 1 次）→ 返回
  熔断：max_turns / max_tokens；超限走降级
```

## 四角色

| 角色 | 触发 | 输入 | 输出（结构化 JSON） | 降级 |
|---|---|---|---|---|
| Recon | analyze | SiteMap 摘要 | 可测入口标注 + 登录会话方案 | 全部标记待测 |
| Attack | detect 按需（增强） | 疑难入口+基线+payload 集 | 定制 payload 建议 | 不启用 |
| Triage | triage | 候选 finding+基线对比+trace 摘要 | confirmed/FP/needs_review+理由 | **全部 needs_review** |
| Report | report | confirmed findings | 报告叙事段落 | 纯模板生成 |

**降级硬规则**：LLM 不可用/超预算不阻塞扫描，扫描永远能出结果。

## 模块 DFD

```mermaid
flowchart LR
    orch(["orchestrator"]) -->|"phase 任务"| session(["AgentSession<br/>loop+预算熔断"])
    session -->|"chat 请求"| llmclient(["LLMClient<br/>OpenAI 兼容·可配 base_url/key/model"])
    llmclient -->|"API 调用"| llm["LLM API"]
    llm -->|"tool_calls / JSON"| llmclient
    session -->|"工具调用"| tools(["tools 工具池<br/>(内置+MCP+skill)"])
    tools -->|"结构化结果"| session
    session -.->|"agent_traces<br/>消息/token/工具序列"| db[("store")]
    session -->|"JSON 结果"| orch
    skills(["skills 索引"]) -.->|"按需 load_skill"| session
```


> 本模块涉及的完整契约定义见 docs/contracts/02-seam-protocols.md §4（LLMClient）+ 03（四角色 I/O schema）。

## 数据契约

- 输入：phase 任务包（SiteMap 摘要 / 候选集 / findings）。
- 输出：每角色一个 JSON schema（pydantic 校验）——引擎/编排代码消费，**不做自由文本解析**。

## 依赖

- 依赖：`tools`（工具池）、`skills`（技能索引）、store（trace 写入）。
- 被依赖：orchestrator。**不依赖 engine**（只消费数据契约）。

## 错误处理

LLM 调用重试 2 次（指数退避）→ 降级路径；JSON 解析失败带错误反馈重试 1 次 → 降级；每次调用计 token 上报 agent_traces（预算可观测）。

## 测试要点

- LLMClient **mock 回归**（prompt 快照对比）；schema 违例重试；预算熔断触发降级；拔掉 LLM 配置整扫描仍 completed（M2 验收）；**接入 agent 时 engine 零改动**（解耦验收）。

## 关联里程碑

M2（runtime + Triage/Report + Recon 简化版）、M3（Attack 增强）。
