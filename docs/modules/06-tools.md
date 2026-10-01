# tools — 工具层（agent 的手）

> agent 可调用能力的统一协议层：内置工具与 MCP 工具同协议，agent 不感知工具来源。每个工具带权限标签。

## 职责边界

- **做**：Tool 协议定义、内置工具实现、权限标签执行（safe/network/destructive 三档）、工具结果结构化。
- **不做**：授权判断本身（authguard 的——network 工具出站前把请求交给它）、MCP 进程管理（mcp 模块的）。

## Tool 协议

```python
class Tool(Protocol):
    name: str
    description: str
    parameters: dict          # JSON Schema
    permission: Literal["safe", "network", "destructive"]
    async def run(self, args: dict, ctx: ToolCtx) -> ToolResult
```

## 内置工具（MVP）

| 工具 | 权限 | 说明 |
|---|---|---|
| `http_request(method,url,headers,body)` | network | 经 AuthGuard 出站 |
| `run_check(check_id, entry_id)` | network | 触发某个 vulndb 检测器 |
| `get_sitemap(scan_id)` | safe | 读 SiteMap 摘要 |
| `get_findings(scan_id, status?)` | safe | 读候选/已验证 finding |
| `load_skill(name)` | safe | 按需加载 skill 全文 |
| `submit_triage(finding_id, verdict, reason)` | safe | Triage 专属提交判定 |
| ~~bash~~ | — | **MVP 不提供**（安全底线，二期评估带审批版本） |

> **B 线实现发现的契约缺口（M1 汇合时对齐）**：`OutboundRequest`（docs/contracts/01 §3）
> 尚无 `headers` / `body` 字段，`GateKeeper.send` 也未透传它们——因此 MVP 的
> `http_request` schema 仅收 `method`/`url`。Attack 角色定制 payload 落地（M3）前，
> 需 C 线 owner 扩展 `OutboundRequest` 并同步双方契约测试。

## 权限三档执行策略

| 档位 | 校验 |
|---|---|
| `safe` | 直接执行（纯读本地） |
| `network` | AuthGuard：目标授权校验 + 限速 + 先落 http_trace 再发包 |
| `destructive` | 授权清单中该检测项被**显式**批准；交互模式首次可二次确认 |

## 模块 DFD

```mermaid
flowchart LR
    agents(["agents"]) -->|"tool_call"| reg(["工具注册表<br/>权限路由"])
    reg -->|safe| builtin(["内置工具(读)"])
    reg -->|network| guard(["AuthGuard<br/>校验+限速+trace"])
    guard --> target["目标站点"]
    reg -->|destructive| policy(["显式授权检查<br/>+二次确认"])
    policy --> guard
    reg -->|"MCP 工具转发"| mcp(["mcp 模块"])
    builtin & guard & policy & mcp -->|"ToolResult(结构化)"| agents
```


> 本模块涉及的完整契约定义见 docs/contracts/02-seam-protocols.md §3（Tool 协议）+ 01（ToolResult/ToolCtx）。

## 数据契约

- 输入：JSON 参数（schema 校验）+ ToolCtx（scan 上下文/会话/发起者——用于 trace 归因）。
- 输出：`ToolResult`（结构化内容或错误；大小截断保护上下文）。

## 依赖

- 依赖：`auth`（network/destructive 路径）、`store`（读侧）、`mcp`（转发）。
- 被依赖：`agents`。

## 错误处理

工具异常不炸 session：错误作为 ToolResult 返回给 LLM 继续推理；参数校验失败立即返回 schema 错误提示。

## 测试要点

- 权限路由矩阵（safe 直行 / network 拒未授权 / destructive 未显式批准拒绝）；结果截断；ToolCtx 归因写入 http_trace。

## 关联里程碑

M2（协议 + 首批工具）、M4（MCP 工具并入池）。
