# api — FastAPI 后端

> 与 CLI 平行的另一个 thin 入口：把 service 层暴露为 REST API（`vh server` 启动，CI/CD 与未来 Web 面板共用）。

## 职责边界

- **做**：路由定义、请求/响应 pydantic schema、错误码映射、OpenAPI 文档（自动）、后台任务触发（扫描是长任务，立即返回 scan_id）。
- **不做**：业务逻辑（全部在 `service`）；任何扫描执行细节。

## 路由面（M5 交付）

| 方法/路径 | 作用 |
|---|---|
| `POST /scans` | 创建扫描（body: targets, checks?, ci?）→ 202 + scan_id |
| `GET /scans` / `GET /scans/{id}` | 列表 / 状态机快照（state + phase + 进度） |
| `POST /scans/{id}/pause·resume·cancel·retry` | 状态机操作 |
| `POST /scans/{id}/retest` | 修复复测 |
| `GET /scans/{id}/trace` / `GET /findings/{fid}/trace` | 时间线 / 单漏洞取证链 |
| `GET /scans/{id}/report?format=md\|html` | 报告下载 |
| `GET/POST/DELETE /authorizations` | 授权清单管理 |
| `GET /skills` `GET /mcps` | 插件清单查询 |

## 模块 DFD

```mermaid
flowchart LR
    ci["CI/CD · 未来 Web 面板"] -->|"HTTP 请求"| routes(["FastAPI 路由<br/>+ pydantic schema"])
    routes -->|"调用"| svc["service 层"]
    svc -->|"领域结果"| routes
    routes -->|"JSON / 报告文件 / 202 scan_id"| ci
```


> 本模块涉及的完整契约定义见 docs/contracts/04-service-api.md（路由契约/HTTP 映射/OpenAPI 快照）。

## 数据契约

- 请求/响应模型与 CLI 共用同一组 pydantic 模型（`service.schemas`）—— **CLI 与 API 语义一致是 M5 验收项**。
- 长任务约定：创建即返回 `202 + scan_id`，进度通过轮询 `GET /scans/{id}`（SSE 二期）。

## 依赖

- 依赖：`service`。
- 被依赖：无（顶层入口）。

## 错误处理

- 领域异常 → HTTP 状态码映射（授权拒绝 403、scan 不存在 404、状态非法迁移 409、目标不可达 502）；未捕获异常统一 500 + trace id。

## 测试要点

- 路由契约测试（httpx AsyncClient + service mock）；同一用例跑 CLI 与 API 断言语义一致；错误码映射表。

## 关联里程碑

M5（`vh server` + API/CLI 一致性验收）。
