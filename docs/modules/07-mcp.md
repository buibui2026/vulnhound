# mcp — MCP Client（外部工具接入）

> "用不同的工具进行"：通过 MCP 协议挂载外部工具服务（nmap/ffuf/nuclei 等的 MCP 封装），其工具自动并入 agent 工具池。

## 职责边界

- **做**：MCP server 注册与生命周期（stdio transport）、`list_tools` 发现、工具协议适配（MCP 工具 → 内部 Tool 协议）、权限标注映射、调用转发。
- **不做**：执行扫描逻辑（外部 server 自己的事）、绕过信任边界（见下）。

## 使用方式

```http
POST /mcps {"name":"nmap-mcp","command":["npx","-y","nmap-mcp-server"]}   # 注册时信任确认
GET /mcps                                                                 # 已挂载 server 与其工具
DELETE /mcps/nmap-mcp
```

## 关键设计

- **Transport**：MVP 支持 stdio（任意命令）；SSE / streamable HTTP 二期。
- **权限映射**：MCP 注解 `readOnlyHint → safe`；**无注解默认 `network`（保守）**。
- **信任边界（明示）**：MCP server 是黑盒进程，其出站行为**无法逐包过 AuthGuard**——所以挂载 MCP server 本身需要用户确认信任（`POST /mcps` 须 `trusted: true`，注册落 `plugin_registrations` 表，进程重启按注册表自动重挂）；目标级授权仍对所有内置工具强制。这一层信任模型写入用户文档。
- **辅助探测约定（M4 接线）**：探测类 MCP server 提供名为 `http_probe` 的工具（入参 `url/status/server/content_type`）。RECON 相位装配层钩子（`service/runtime._mcp_aux_probe`）经 GateKeeper 抓基线后调用它——**出站唯一**：包由门卫发（`initiator=mcp:http_probe`，trace 可归因），MCP 工具只消费摘要做分析，自身不出站。
- 挂/摘 MCP server 不影响核心扫描（可插拔）。

## 模块 DFD

```mermaid
flowchart LR
    user["安全工程师"] -->|"POST /mcps（信任确认）"| registry(["server 注册表<br/>stdio 命令+配置"])
    registry -->|"启动进程"| server(["MCP Server 进程<br/>(外部黑盒·被信任)"])
    server -->|"list_tools"| registry
    registry -->|"工具→Tool 协议适配<br/>权限标注映射"| pool(["tools 工具池"])
    agents(["agents"]) -->|"tool_call 经池转发"| server
    server -->|"结构化结果"| agents
```


> 本模块涉及的完整契约定义见 docs/contracts/02-seam-protocols.md §3（Tool 协议，MCP 工具同协议接入）。

## 数据契约

- 输入：注册命令行 / agent 工具调用。
- 输出：Tool 协议实例（name/schema/permission/run）→ 进入 tools 工具池，per-agent 可排除。

## 依赖

- 依赖：`tools`（协议复用）、store（注册表持久化）。
- 被依赖：`tools`（转发）、`service`（管理用例）。

## 错误处理

server 启动失败/超时 → 该 server 工具不入池并告警（不阻塞扫描）；调用超时 → ToolResult 错误返回；进程崩溃 → 自动重启 1 次后标记不可用。

## 测试要点

- 用一个 echo 型测试 MCP server 走通 add→list→调用；无注解工具默认 network 的映射测试；server 不可达时扫描照常完成的负向测试。
- M4 验收：探测型 server（`tests/mcp/probe_server.py`）真机挂载——扫描 trace 含 `mcp:http_probe` initiator 归因；未信任挂载 422；注册持久化跨进程重启重挂（`tests/api/test_api.py`、`tests/integration/test_m4_plugins.py`）。

## 关联里程碑

M4（stdio client + 挂 1 个真实 MCP 工具完成辅助检测）✅。
