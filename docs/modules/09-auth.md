# auth — AuthGuard 与授权清单（合法性心脏）

> 全系统**唯一出站请求出口**：授权校验、限速、trace 前置落库。fail-closed——未授权目标一个包都发不出去。

## 职责边界

- **做**：授权清单匹配（target_pattern/expires/allowed_check_ids）、审批单生成（human-in-loop 数据）、令牌桶限速（per-target）、出站请求门卫（引擎与 agent 工具共用）、授权生命周期管理。
- **不做**：发起请求本身（调用方构造好请求交给它）、状态机迁移（orchestrator 的）。

## 授权清单（authorizations 表）

```yaml
target_pattern: http://localhost:8080/*
scope:
  exclude_paths: [/admin/*]
  max_rate: 5                  # 默认保守限速 req/s，per-target 令牌桶
allowed_check_ids: [sqli-error, xss-reflected]   # 来自 vulndb；"all" 须显式写
expires_at: 2026-10-30
approved_by: cli:yangkun
```

## 出站门卫流程

```mermaid
flowchart TD
    caller["engine / tools 调用方"]
    req(["出站请求接收<br/>附 check_id+归因"]) --> match(["P 授权匹配<br/>target_pattern + 有效期"])
    match -->|未命中| mode(["模式判定<br/>交互 / CI"])
    mode -->|交互| prompt(["审批单生成<br/>目标/范围/检测项/有效期"]) --> decision(["人工决策<br/>y / n"])
    decision -->|y| write[("写入授权清单")] --> gate
    decision -->|n| reject(["拒绝处理<br/>scan 置 rejected"])
    mode -->|CI| reject2(["直接拒绝<br/>fail-closed"])
    match -->|命中| check(["检测项白名单校验<br/>allowed_check_ids"])
    check -->|"否"| skip(["检测器跳过<br/>报告注明'未授权未执行'"])
    check -->|是| rate(["令牌桶限速<br/>per-target"]) --> trace[("先落 http_trace")] --> send(["放行发包"])
```


> 本模块涉及的完整契约定义见 docs/contracts/02-seam-protocols.md §6（GateKeeper）+ 01（OutboundRequest/GuardDecision/授权域）。

## 数据契约

- 输入：`OutboundRequest`（目标 URL/check_id/发起者归因）。
- 输出：放行（附 trace id）或 `AuthorizationDenied`（含原因：未授权/过期/检测项未批准/超速等待）。

## 依赖

- 依赖：`store`（清单+trace 落库）。
- 被依赖：`engine`、`tools`、`service`（管理用例 `GET/DELETE /authorizations`）。**不依赖 orchestrator**（门卫与状态机解耦，双保险）。

## 错误处理

清单读取失败按"未授权"处理（fail-closed 默认安全）；限速等待异步化（不阻塞其他目标）；审批超时视为拒绝。

## 测试要点

- **负向安全测试（必测）**：未授权目标发包必须被拒；过期授权被拒；检测项白名单外跳过；CI 模式绝不交互；先落 trace 后发包的顺序断言；限速令牌桶行为。

## 关联里程碑

M0（清单+审批+门卫 v1）、M3（destructive 检测项显式批准路径）。
