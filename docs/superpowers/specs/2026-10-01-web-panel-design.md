# VulnHound Web 面板（M6）设计文档

日期：2026-10-01 · 状态：原型已确认 · 阶段：brainstorming 产出 → writing-plans

---

## 1. 概述

FastAPI 后端的 Web 管理面板：消费既有 REST API，提供漏扫全流程的图形化操作台（登录 → 目标授权 → 扫描 → 审批 → 报告），并可视化 Agent 执行过程与插件管理。

**原型**：`prototype/panel-prototype.html`（一次性 · 13 页 · 已确认）

## 2. 已确认决策

| # | 决策点 | 结论 |
|---|--------|------|
| D1 | 功能范围 | 总览+详情、发起+审批、报告查看、漏洞库、Agent Runtime（含执行流）、MCP、Skill |
| D2 | 技术栈 | Vue 3 + TypeScript + Vite（`frontend/` 目录，独立 package.json） |
| D3 | 实时性 | SSE（`GET /scans/{id}/events` 新增端点） |
| D4 | 鉴权 | 无鉴权+仅本地（绑 127.0.0.1）；配置 `VH_PANEL_USER/PASS` 时启用登录 |
| D5 | 设计系统 | cross-product-ui-design-system（亮色默认 · 令牌分层 · 品牌蓝 #2f66f5 只做动作） |
| D6 | Skill 安装 | ZIP 上传（multipart，服务端解压校验 SKILL.md） |
| D7 | 布局 | 左侧控制面板 224px（4 组导航）+ 内容区居中 960px |
| D8 | 时间线 | 执行时间线=宏观 phase 级；Agent 执行流=微观 LLM 轮次级（下钻链接关联） |

## 3. 页面清单（13 页）

| 路由 | 页面 | 内容 | 数据来源 |
|------|------|------|----------|
| `/login` | 登录 | 居中卡；仅配 VH_PANEL_USER 时显示 | POST /auth/login **[新增]** |
| `/targets` | 目标与授权 | 步骤条+添加表单+连接测试+目标表+授权记录 | GET /targets **[新增]** · POST /targets/probe **[新增]** · /authorizations CRUD |
| `/targets/authorize` | 授权配置 | 检测项勾选（destructive 警标）+ 有效期 | POST /authorizations |
| `/scans/new` | 发起扫描 | 已授权目标预选+检测项+CI 开关 | POST /scans |
| `/scans` | 扫描列表 | 表格：状态/phase/请求数/操作 | GET /scans（5s 轮询） |
| `/scans/:id` | 扫描详情 | phase 进度条+**富时间线**（时间→事件→内容）+findings 表+trace 流 | GET /scans/{id}/events **[新增 SSE]** · trace |
| `/scans/:id/report` | 报告 | md/html 切换+下载+autoescape | GET /scans/{id}/report |
| `/approvals` | 审批中心 | awaiting_approval 集中处理（勾选/ttl/批准/拒绝） | GET /scans?states=awaiting · approve |
| `/vulndb` | 漏洞库 | 7 检测项：严重度/入口/验证器/destructive/启停 | GET /checks **[新增]** |
| `/runtime` | Agent Runtime | LLM 配置+四角色卡+**Agent 执行流时间线**（LLM 轮次/工具调用/输出 JSON） | GET /runtime/status **[新增]** · GET /scans/{id}/agent-events **[新增]** |
| `/mcp` | MCP Server | 注册表单（信任确认）+已挂列表+工具+权限 | /mcps CRUD（已有） |
| `/skills` | Skill | **ZIP 拖拽上传**+已装列表+强制挂载角色 | POST /skills **[改 multipart]** · GET/DELETE |
| `/scans/:id/agent-flow` | Agent 执行流详情 | 从时间线下钻的完整单 agent 执行流 | 同 agent-events |

## 4. API 缺口清单（8 项，走先行 PR 协议）

| # | 端点 | 方法 | 说明 | Store 影响 |
|---|------|------|------|-----------|
| 1 | `/auth/login` | POST | 面板登录（VH_PANEL_USER/PASS 校验→token） | 无（内存 token） |
| 2 | `/targets` | GET | 目标登记列表（URL/连接状态/授权状态/有效期） | 需 targets 表扩展或从 scans/authorizations 派生 |
| 3 | `/targets/probe` | POST | 连通性预检（GET→可达/不可达/延迟/Server 指纹） | 无（经门卫·trace 留痕） |
| 4 | `/scans/{id}/events` | GET(SSE) | text/event-stream：snapshot/update/done | 无（1s 轮 store 推增量） |
| 5 | `/checks` | GET | vulndb 检测项目录（id/name/severity/applies_to/destructive/enabled） | 需 enabled 状态持久化 |
| 6 | `/runtime/status` | GET | LLM 连通性/角色配置/降级状态/最近调用聚合 | 无（读 env+注册表） |
| 7 | `/scans/{id}/agent-events` | GET | **结构化 agent 执行流事件**（LLM 决策/工具调用参数与结果/输出 JSON） | **新表 agent_events**（现有 agent_traces 只存哈希摘要） |
| 8 | `/skills` | POST | **改 multipart/form-data**（ZIP 上传→解压→校验 SKILL.md→安装） | 修改现有 JSON 端点 |

## 5. 架构

```
frontend/（Vue 3 + TS + Vite）
  dev：vite :5173 ──proxy──▶ FastAPI :8000
  prod：make panel-build → dist（gitignored）→ FastAPI StaticFiles 挂载

后端改动（仅 api 层 + 少量 store 扩展）：
  routes_auth.py（新）→ /auth/login
  routes_targets.py（新）→ /targets, /targets/probe
  routes_sse.py（新）→ /scans/{id}/events
  routes_checks.py（新）→ /checks
  routes_runtime.py（新）→ /runtime/status, /scans/{id}/agent-events
  routes_skills.py（改）→ multipart ZIP
  store: agent_events 新表 + targets 派生查询
  app.py: 静态挂载 + SPA fallback + CORS(dev)
```

**领地合规**：全部新路由文件在 `api/`（各系独占无冲突）；`store` 扩展走契约变更纪律；`orchestrator/engine/agents` 零触碰。

## 6. Agent 执行流数据模型（第 7 项缺口展开）

```sql
CREATE TABLE agent_events(
  id TEXT PRIMARY KEY,
  scan_id TEXT NOT NULL,
  role TEXT NOT NULL,           -- recon / triage / report / attack
  seq INTEGER NOT NULL,          -- 事件序号（同一 scan+role 内递增）
  event_type TEXT NOT NULL,     -- task_start / llm_call / tool_call / output / done
  ts TEXT NOT NULL,
  -- event_type 特定字段（JSON 存储）：
  -- task_start: {task_json}
  -- llm_call:   {turn, tokens_in, tokens_out, decision, message_digest}
  -- tool_call:  {tool_name, permission, args_json, result_json, trace_id}
  -- output:     {output_json, schema_valid}
  -- done:       {total_turns, total_tokens, total_tools}
  payload_json TEXT NOT NULL
);
```

写入方：`agents/session.py` 在现有 `_write_trace` 旁追加结构化事件发射（新 sink 参数，不改现有 agent_traces——向后兼容）。

## 7. SSE 契约

```
GET /scans/{id}/events → text/event-stream
  event: snapshot  {"state","phase","findings_summary","progress"}
  event: update    同上 + new_events[]（状态迁移增量）
  event: done      {"state": 终态}
  每 15s 心跳；scan 不存在 → 404
```

## 8. 设计令牌（照搬原型）

```css
/* 视觉令牌 */
--brand-500:#2f66f5; --page-bg:#f6f7f9; --surface:#ffffff;
--text-primary:#1a1a1a; --text-secondary:#6b7280; --border:#e5e7eb;
--radius-md:6px; --radius-lg:8px;
/* 暗主题：仅重映射语义令牌 */
```

侧栏 224px · 内容 960px · 4 组（工作流/人工介入/能力/输出）· Lucide 图标。

## 9. 测试

| 层 | 内容 |
|---|---|
| 后端单测 | 各新路由（SSE 流序列/ZIP 解压校验/登录 token/probe 经门卫）+ 快照重建 |
| 前端单测 | vitest：路由守卫/组件冒烟/SSE mock |
| E2E | Playwright：登录→添加目标→测试连接→授权→发起扫描→审批→SSE 推进→报告 |
| CI | integration.yml 增 panel job：node + vitest + Playwright |

## 10. 非目标

- Web 面板不做扫描引擎逻辑（纯消费 API）
- 不做用户注册/角色权限（单用户本地工具）
- 不做暗色主题切换以外的主题定制
- OpenAPI 快照门禁照常（所有新路由入档）
