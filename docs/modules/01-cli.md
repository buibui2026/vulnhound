# cli — 命令行入口

> Thin 命令层：解析参数、调 service、渲染终端输出。不含任何扫描逻辑。

## 职责边界

- **做**：命令定义（typer）、参数/选项解析、终端表格与进度渲染、交互式审批 UI（human-in-loop）、退出码约定。
- **不做**：业务逻辑（一律调 `service`）、直接访问 store / engine / agents。

## 命令面

| 命令 | 作用 |
|---|---|
| `vh scan start <targets...>` | 发起扫描（多目标；`--ci` 非交互；`--checks` 限定检测项） |
| `vh scan pause / resume / cancel / retry <id>` | 状态机操作 |
| `vh scan retest <id>` | 修复复测 |
| `vh status` | 全部 scan 状态机快照 |
| `vh trace <scan-id> [--finding <fid>]` | 时间线 / 单漏洞取证链 |
| `vh target add/list` | 目标登记 |
| `vh auth list/revoke/renew` | 授权清单管理 |
| `vh skill install/list/remove` | skill 管理 |
| `vh mcp add/list/remove` | MCP server 管理 |
| `vh lab up/down` | DVWA 靶场启停 |
| `vh server` | 启动 FastAPI 后端（M5） |
| `vh report gen <scan-id> [--format html]` | 重新渲染报告 |

## 模块 DFD

```mermaid
flowchart LR
    user["安全工程师"] -->|"命令行参数"| parse(["参数解析/校验"])
    parse -->|"调用请求"| svc(["service 层<br/>业务用例"])
    svc -->|"结果/进度事件"| render(["终端渲染（表格/进度）"])
    render -->|"输出"| user
    svc -->|"审批请求"| prompt(["交互审批 UI"])
    prompt -->|"y / n"| svc
```


> 本模块涉及的完整契约定义见 docs/contracts/04-service-api.md（CLI 退出码/请求响应模型）。

## 数据契约

- 输入：argv（typer 解析为 pydantic 请求模型）。
- 输出：终端文本 + 进程退出码（0 成功 / 2 授权拒绝 / 3 扫描失败 / 4 参数错误）。

## 依赖

- 依赖：`service`（唯一下游）。
- 被依赖：无（最顶层）。

## 错误处理

- service 抛出的领域异常映射为友好错误信息 + 对应退出码；`--ci` 模式下交互组件一律禁用（审批改为直接拒绝）。

## 测试要点

- 命令解析矩阵；退出码映射；`--ci` 下无交互的负向测试；输出快照测试（rich 表格）。

## 关联里程碑

M0（骨架+审批交互）、M1（status/trace）、M5（server 命令）。
