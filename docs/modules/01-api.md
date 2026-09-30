# api — FastAPI 后端（唯一入口）

> Thin 入口层：把 service 层暴露为 REST API。无 CLI —— 工程师、CI/CD、未来 Web 面板全部走这组 API。

## 职责边界

- **做**：路由定义、请求/响应 pydantic schema、错误码映射、OpenAPI 文档（自动）、后台任务触发（扫描是长任务，立即返回 scan_id）。
- **不做**：业务逻辑（全部在 `service`）；任何扫描执行细节。

## 路由面（M0 骨架 → M5 完整）

| 方法/路径 | 作用 |
|---|---|
| `POST /scans` | 创建扫描（body: targets, checks?, ci?）→ 202 + scan_id |
| `GET /scans` | 全部 scan 状态机快照（多目标总览） |
| `GET /scans/{id}` | 单 scan 快照（state + phase + 进度） |
| `POST /scans/{id}/pause·resume·cancel·retry` | 状态机操作 |
| `GET /scans/{id}/approval` | **取审批单**（human-in-loop 展示层） |
| `POST /scans/{id}/approve` | **提交批准/拒绝**（ApprovalDecision） |
| `POST /scans/{id}/retest` | 修复复测 |
| `GET /scans/{id}/trace` / `GET /findings/{fid}/trace` | 时间线 / 单漏洞取证链 |
| `GET /scans/{id}/report?format=md\|html` | 报告下载 |
| `GET/POST/DELETE /authorizations` | 授权清单管理（CI 预授权走这里） |
| `GET/POST/DELETE /skills` | skill 安装/列表/卸载 |
| `GET/POST/DELETE /mcps` | MCP server 注册/列表/移除（注册时信任确认） |

## 模块数据流图

```mermaid
flowchart LR
    caller["工程师 / CI / 未来 Web 面板"] -->|"HTTP 请求"| routes["FastAPI 路由<br/>+ pydantic schema"]
    routes -->|"调用"| svc["service 层"]
    svc -->|"领域结果 / 审批单"| routes
    routes -->|"JSON / 报告文件 / 202 scan_id"| caller
```

## 数据契约

- 请求/响应模型定义于 `contracts/service_io.py`，与测试共用；OpenAPI 自动生成的 schema 即 API 契约的机器可读版，CI 做快照防漂移（M5 门禁）。
- 长任务约定：创建即返回 `202 + scan_id`，进度轮询 `GET /scans/{id}`（SSE 二期）。

## 依赖

- 依赖：`service`。
- 被依赖：无（最顶层入口）。

## 错误处理

- 领域异常 → HTTP 状态码映射（授权拒绝 403、scan 不存在 404、非法状态迁移 409、目标不可达 502）；未捕获统一 500 + trace id。映射表见 [contracts/04](../contracts/04-service-api.md)。

## 测试要点

- 路由契约测试（httpx AsyncClient + service mock）；审批端点走查（取单→批准→授权落库）；错误码映射表全量断言；OpenAPI 快照。

## 关联里程碑

M0（骨架：POST /scans + 审批端点 + 授权 CRUD）、M5（全量路由 + OpenAPI 快照门禁）。
