# VulnHound

Web 漏洞扫描系统：FastAPI 后端 + 确定性检测引擎 + 可拔插 LLM 研判层。每一发出站请求先过
授权门卫落 trace 再发包（human-in-the-loop 审批回路），无 LLM 配置时全管线自动降级依旧完整跑通。

- **审批回路**：`POST /scans` → `awaiting_approval` 出审批单 → 工程师批准后才发包；CI 模式未预授权直接拒（fail-closed）。
- **检测器 ×7**：sensitive-files、SQL 注入四件套（含盲注时延）、文件上传等，各配低影响 POC 验证器，DVWA low 下 7/7 confirmed。
- **LLM 可拔**：Recon/Attack/Triage/Report 四 agent 角色，任意 OpenAI 兼容 API；三项 env 缺一即整体降级，扫描仍 completed。
- **多目标并发**：一次 `POST /scans` 多目标扇出，按 scan_id 严格隔离（trace/finding/报告零串扰，真机 4 目标实测）。
- **插件面**：MCP server（stdio）与开源 SKILL.md 可注册挂载，随时可拔（拔掉照常扫）。
- **全链可审计**：每个 HTTP 包先落 `http_trace` 再发出，finding 带证据链，报告 MD/HTML（autoescape 防 XSS）。

## 快速开始

前置：[uv](https://docs.astral.sh/uv/)、Docker（跑 DVWA 靶场）。

```bash
# ① 起靶场（DVWA，http://localhost:8080，admin/password；含幂等建库）
make lab-up

# ② 起 API 服务（http://localhost:8000，交互式文档 /docs）
uv run uvicorn vulnhound.api.app:create_app --factory --port 8000
```

一次完整扫描（含审批回路）：

```bash
# ① 提交扫描 → 202 + awaiting_approval（未批不发包）
curl -s -X POST http://localhost:8000/scans \
  -H 'Content-Type: application/json' \
  -d '{"targets": ["http://localhost:8080/"], "checks": ["sensitive-files"]}'
# → {"scan_id":"…","state":"awaiting_approval"}

# ② 看审批单（来自 vulndb 检测项目录）
curl -s http://localhost:8000/scans/<scan_id>/approval

# ③ 批准 → 全管线开跑（crawl→detect→verify→triage→report）
curl -s -X POST http://localhost:8000/scans/<scan_id>/approve \
  -H 'Content-Type: application/json' \
  -d '{"approved": true, "approved_check_ids": ["sensitive-files"], "ttl_days": 30}'

# ④ 轮询至 completed
curl -s http://localhost:8000/scans/<scan_id>

# ⑤ 取报告（md / html）与全链 trace
curl -s "http://localhost:8000/scans/<scan_id>/report?format=html"
curl -s http://localhost:8000/scans/<scan_id>/trace
```

报告文件落在进程工作目录 `.vh/reports/`。登录态凭据测试自带默认（admin/password）；
显式设置 `VH_LAB_USER/PASS` 属 host 级配置，会使**所有**扫描走登录态（请求量大增）。
LLM 研判/叙事见 [.env.example](./.env.example)
（`VH_LLM_BASE_URL / VH_LLM_API_KEY / VH_LLM_MODEL` 三项齐全才启用，绝不写入 git/报告/trace）。

## Make 目标

| 命令 | 作用 |
|---|---|
| `make lab-up` | 起 DVWA 靶场 + 等就绪 + 幂等建库（`lab-down` / `lab-logs` 配套） |
| `make check` | ruff + pyright + lint-imports（静态三查，分层单向护栏） |
| `make test` | 单测全量（无 `VH_LAB` 时集成自动跳过） |
| `make markers` | 冲突标记检查（防带 `<<<<<<<` 提交） |
| `make dryrun` | 分支 vs main 合并干跑（merge-tree） |
| `make replay` | 三特性并行重演验收（注册制 0 冲突物理证明，可传 `BASE` 参数） |

真机集成验收：`make lab-up && VH_LAB=1 VH_LAB_USER=admin VH_LAB_PASS=password uv run pytest tests/integration -v`

## 架构一图

标准组件图记法（方框 = 模块，圆柱 = 数据存储，箭头标签 = 流动的契约对象；图例风格同
[docs/diagrams](./docs/diagrams/README.md)，完整四图见该目录）：

```mermaid
flowchart TB
    engineer["安全工程师 / CI"]

    subgraph entry["入口层"]
        api["api · FastAPI<br/>REST 唯一入口 + OpenAPI"]
    end
    subgraph biz["业务层"]
        service["service<br/>业务用例编排 + 三 wiring"]
    end
    subgraph orch_layer["编排层"]
        orch["orchestrator<br/>状态机 + phase 注册表 + 多目标并发调度"]
    end
    subgraph capability["能力层（可拔插件优先）"]
        engine["engine<br/>爬虫 / 检测器×7 / 验证器"]
        agents["agents<br/>Recon·Attack·Triage·Report<br/>（LLM 可拔，缺配置自动降级）"]
        tools["tools 工具池<br/>权限三档路由"]
        skills["skills<br/>开源 SKILL.md 挂载"]
        mcp["mcp client<br/>外部工具源（stdio）"]
        auth["auth · AuthGuard<br/>授权清单 · 限速 · 先落 trace 再发包"]
        report["report<br/>Jinja2 MD/HTML"]
        vulndb["vulndb<br/>CheckDef YAML 检测目录"]
    end
    subgraph infra["基础层"]
        store[("store · SQLite WAL<br/>授权清单 D1 · 扫描数据仓 D2 · 插件注册表")]
    end
    contracts["contracts 契约包（零依赖，被所有人 import）"]

    engineer -->|"StartScanRequest / ApprovalDecision"| api
    api -->|请求模型| service
    service -->|"用例调用 / ScanEvent"| orch
    orch -->|"EngineTask"| engine
    orch -->|"AgentTask"| agents
    engine -->|"CandidateFinding / Verdict"| orch
    agents -->|"Recon/Triage/Report Output"| orch
    agents <-->|"ToolCall / ToolResult"| tools
    mcp -->|"Tool 实例（同协议）"| tools
    skills -.->|"SkillMeta 索引按需加载"| agents
    engine & tools -->|"OutboundRequest"| auth
    auth -->|"GuardDecision 放行+限速"| engine & tools
    auth -->|"经授权门卫的探测 / payload / POC"| target["授权目标站点"]
    agents <-->|"判定/叙事 JSON"| llm["LLM API（OpenAI 兼容，可拔）"]
    vulndb -->|"CheckDef + payload 集"| engine
    orch & engine & agents & auth -.->|"契约行读写"| store
    store -->|"findings + 证据链"| report
    report -->|"MD/HTML 报告"| engineer
    api & service & orch & engine & agents & tools & skills & mcp & auth & store & report & vulndb ==>|"import"| contracts
```

边界硬约束（CI 里 import-linter 5 契约双保险）：分层单向 import；contracts 零依赖；
engine 不感知 agents/auth/store；agents 与 engine 互相不可见；一切出站必经 `GateKeeper.send`。

## 测试与 CI 门禁

| 门禁 | 命令 | 守什么 |
|---|---|---|
| 四连 | `uv run pytest -q` + `make check` | 单测 + 静态三查 |
| 契约指纹 | `uv run pytest tests/contracts/test_fingerprint.py -q` | 契约漂移即红 |
| OpenAPI 快照 | `uv run pytest tests/api/test_openapi_snapshot.py -q` | API 面漂移即红（再生成跑 `scripts/export_openapi.py`） |
| 真机集成 | `VH_LAB=1 uv run pytest tests/integration -q` | DVWA 端到端（并发隔离/HTML/7 检测器） |
| GitHub Actions | `.github/workflows/` | `ci.yml`（push/PR 静态+单测）、`integration.yml`（DVWA service 容器）、`release.yml`（tag v* 构建，publish 占位未启用） |

## 文档索引

| 文档 | 内容 |
|---|---|
| [主设计文档 spec](./docs/superpowers/specs/2026-09-30-vulnhound-design.md) | 需求/架构/里程碑（M0–M5）总纲 |
| [解耦教义](./docs/architecture/decoupling-doctrine.md) | 并行开发方法论（注册制/契约指纹/合并协议） |
| [模块边界矩阵](./docs/modules/boundaries.md) | 12 模块职责/唯一归属/import 白名单 |
| [ADR-0001](./docs/adr/0001-phase-registry-decoupling.md) | phase 注册表解耦重构决策记录 |
| [契约文档](./docs/contracts/) | 数据契约 / 六接缝协议 / agent IO / service API |
| [图表四张](./docs/diagrams/README.md) | 组件图 / 状态机 / 生命周期流程图 / 时序图 |
| [模块文档 ×12](./docs/modules/README.md) | 每模块职责/接口/数据流/测试要点 |
| [OpenAPI 快照](./docs/api/openapi.json) | API 契约冻结面 |

## License

TBD（待定——发布前定稿，`release.yml` 的 PyPI 发布占位与之联动）。
