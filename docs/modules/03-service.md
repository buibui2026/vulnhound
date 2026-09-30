# service — 业务逻辑层（CLI 与 FastAPI 的共同地基）

> 全部用例的编排入口：CLI 和 API 都是它的薄壳。未来加 Web 面板时这层原样复用。

## 职责边界

- **做**：用例实现（发起扫描/审批/暂停/重试/复测/报告重渲染/trace 查询/插件管理）、pydantic 请求响应模型、调用 orchestrator 与 store、组织 human-in-loop 回调。
- **不做**：状态机迁移规则（orchestrator 的）、HTTP 细节（cli/api 的）、SQL（store 的）。

## 关键用例（接口）

```python
class ScanService:
    async def start_scan(req: StartScanRequest) -> ScanRef          # 建记录→触发授权检查→入调度队列
    async def approve(scan_id, decision: ApprovalDecision) -> None  # human-in-loop 回调落点
    async def pause/resume/cancel/retry(scan_id) -> ScanState
    async def retest(scan_id) -> ScanRef
    async def get_scan(scan_id) -> ScanSnapshot                     # state+phase+findings 概要
    async def get_trace(scan_id, finding_id=None) -> TraceView

class AuthService:   # 授权清单读写、审批单生成
class PluginService: # skill / mcp 安装、列表、信任确认
class ReportService: # 渲染/重渲染报告
```

## 模块 DFD

```mermaid
flowchart LR
    entry["CLI / FastAPI"] -->|"请求模型"| svc(["service 用例编排"])
    svc -->|"建 scan / 状态操作"| orch(["orchestrator"])
    svc -->|"授权查询/审批单"| auth(["auth · AuthGuard"])
    svc -->|"落库/查询"| store[("SQLite (store)")]
    svc -->|"插件安装"| plugins(["skills / mcp"])
    orch -->|"进度/结果事件"| svc
    svc -->|"响应模型"| entry
```


> 本模块涉及的完整契约定义见 docs/contracts/04-service-api.md（用例签名）+ 01（全部传输类型）。

## 数据契约

- 对上：pydantic 请求/响应模型（CLI、API、测试共用）。
- 对下：orchestrator 的 ScanHandle、store 的领域对象、auth 的 AuthorizationRecord。

## 依赖

- 依赖：`orchestrator`、`auth`、`store`、`skills`、`mcp`、`report`。
- 被依赖：`cli`、`api`。

## 错误处理

- 领域异常体系（AuthorizationDenied / IllegalTransition / TargetUnreachable / PluginError…）在此定义并向上映射。

## 测试要点

- 用例级单测（orchestrator/store 全 mock）——这层测的是编排正确性，不是扫描正确性；审批回调路径覆盖。

## 关联里程碑

M0（start_scan + 审批回路）、逐里程碑随用例扩展。
