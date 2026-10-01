# Service 层契约（FastAPI API 唯一入口）

> 同一组 pydantic 请求/响应模型（`src/vulnhound/contracts/service_io.py`），api 路由与测试共同消费。无 CLI；工程师、CI、未来 Web 面板全部走这组 API。

## §1 请求/响应模型

```python
class StartScanRequest(BaseModel):
    targets: list[str]                      # 多目标
    checks: list[str] | None = None         # 限定检测项；None=授权清单全量
    ci: bool = False                        # CI 模式：未授权直接拒
    max_concurrency: int = 3

class ScanRef(BaseModel):
    scan_id: str
    state: ScanState

class ScanSnapshot(BaseModel):
    scan_id: str; target: str
    state: ScanState; phase: ScanPhase | None
    findings_summary: dict[str, int]        # status → count
    progress: dict[str, int]                # entries_tested / requests_sent / …

class TraceView(BaseModel):
    scan_id: str
    events: list[ScanEventRow]
    http_traces: list[HttpTraceRow]
    agent_traces: list[AgentTraceRow]

class FindingChain(BaseModel):
    """单漏洞完整取证链：GET /findings/{fid}/trace 的输出。"""
    finding: Finding
    evidence: list[Evidence]
    http_traces: list[HttpTraceRow]
    triage: str | None                      # TriageOutput.reason

class ApprovalView(BaseModel):
    request: ApprovalRequest                # GET /scans/{id}/approval 展示
    # 决策通过 POST /scans/{id}/approve（body: ApprovalDecision）提交

# POST /skills（M6）：multipart/form-data 字段 file（ZIP 字节流）——无请求模型；
# 服务端解压 tmpdir → 唯一 SKILL.md → frontmatter 校验 → 拷入 skills 目录

class MountMcpRequest(BaseModel):           # POST /mcps（M4）
    name: str
    command: list[str]                      # stdio 启动命令
    trusted: bool = False                   # 显式信任确认（缺省拒绝 → 422）

class McpView(BaseModel):                   # GET /mcps 条目（M4）
    name: str
    command: list[str]
    status: str                             # available / failed / unavailable
    tool_names: list[str]
    trusted: bool
```

## §2 用例签名（service 对外接口）

```python
class ScanService:
    async def start_scan(req: StartScanRequest) -> ScanRef
    # 多目标扇出：每 target 一个 scan，返回首个 scan_id；总览走 list_scans/GET /scans
    async def approve(scan_id: str, decision: ApprovalDecision) -> ScanRef
    async def pause(scan_id: str) -> ScanSnapshot      # phase 边界生效，断点保留
    async def resume(scan_id: str) -> ScanSnapshot     # 回 scan.phase 断点
    async def cancel(scan_id: str) -> ScanSnapshot     # 边界取消，剩余 phase 跳过
    async def retry(scan_id: str) -> ScanSnapshot      # failed 从断点重跑
    async def retest(scan_id: str) -> ScanRef          # completed → 复测全 pipeline
    async def get_scan(scan_id: str) -> ScanSnapshot   # findings_summary + progress 组装
    async def list_scans(states: list[ScanState] | None = None) -> list[ScanSnapshot]
    async def get_trace(scan_id: str) -> TraceView
    async def get_finding_chain(finding_id: str) -> FindingChain  # GET /findings/{fid}/trace

class AuthService:      # list/create/revoke（M0 已交付；renew 随 M5）

class PluginService:   # M4 已交付：skills/mcps 安装、挂载（信任确认）、卸载、重启恢复
    async def list_skills() -> list[SkillMeta]
    async def install_from_zip(zip_bytes: bytes) -> SkillMeta    # 201 {status,skill}（M6）
    async def uninstall_skill(name: str) -> None                 # 未装 → 422
    async def list_mcps() -> list[McpView]                       # 注册 + 实时状态
    async def mount_mcp(name, command, *, trusted) -> list[str]  # 返回并入池的工具名
    async def unmount_mcp(name: str) -> None
    async def restore() -> None                                  # 启动时按注册表重挂 MCP

class ReportService:    # render(scan_id, fmt) → 文件路径（M1 已交付 gen/render）

组装入口：``service.runtime.open_runtime(db_path, *, ci, http, skills_dir)`` —— api 唯一依赖；
含启动恢复（遗留 running→paused，authorized/retesting 孤儿重新入队）+ MCP 注册表重挂。
```

## §3 错误 → HTTP 映射

| 领域异常 | HTTP 状态码 |
|---|---|
| `AuthorizationDenied` | 403 |
| `ScanNotFound` | 404 |
| `IllegalTransition` | 409 |
| `TargetUnreachable` | 502 |
| `PluginError` | 422 |
| `LLMUnavailable`（已降级则不抛） | — |
| 未捕获 | 500（带 trace id） |

## §4 长任务与审批约定

- `start_scan` / `retest` 立即返回 `ScanRef`（HTTP 202），进度轮询 `GET /scans/{id}`；SSE 推送二期。
- **human-in-loop 审批回路（纯 API）**：`GET /scans/{id}/approval` 取审批单 → 人确认 → `POST /scans/{id}/approve` 提交 ApprovalDecision → 授权落库 → scan 继续。CI 模式（`ci: true`）不走此回路，未预授权直接 rejected。
- CI 预授权：`POST /authorizations` 提前写入授权清单。
- **插件面（M4）**：`GET/POST/DELETE /skills`、`GET/POST/DELETE /mcps` 全路由收口（M5 OpenAPI 快照门禁的前置条件）。MCP 挂载须显式 `trusted: true`（信任确认），未确认 → 422；注册落 `plugin_registrations` 表，进程重启按注册表重挂（skills 为文件态，天然持久）。
- **技能 ZIP 上传（M6，spec §4 #8）**：`POST /skills` 改 multipart/form-data（字段 `file`，ZIP 字节流），取代 M4 的 JSON `source` 安装。服务端安全解压 tmpdir（拒 zip-slip）→ 要求恰一个技能目录 → frontmatter 校验（name/description 必填）→ 拷入 skills 目录；任一失败 → 422 PluginError 且零残留。成功 → 201 `{status: "installed", skill: SkillMeta}`。

## §5 OpenAPI 与文档同步

FastAPI 自动生成的 OpenAPI schema 即 API 契约的机器可读版；CI 校验 OpenAPI 快照防漂移（M5 门禁）。
