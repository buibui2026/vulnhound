# M5 收尾实施计划

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** M5 收官——CI/CD 全绿、OpenAPI 快照门禁、多目标并发真机实测、HTML 报告端到端、重构递延 Minor 清理、文档收口，项目达到 spec 定义的完整交付态。

**Architecture:** 全部为新增文件（workflows/scripts/tests/README）+ 少量 owner 文件内修复（evidence 链键、注解恢复）。无新 phase、无契约变更（若有须走先行 PR 协议）。按解耦教义执行：新增为主，编辑仅限 owner 文件。

**Tech Stack:** 现栈；CI 用 GitHub Actions（actions/checkout@v4 + setup-uv + docker-compose service）。

**Spec:** [主设计文档 §21 M5 行](../../../specs/2026-09-30-vulnhound-design.md) + [递延 Minor 终审 triage](../../../adr/0001-phase-registry-decoupling.md)（合并历史中的终审报告）

## Global Constraints

- 行为等价仅对修复项适用（evidence 链键是修 bug，允许行为**变正确**，须有失败测试先行）。
- 四连门禁 + `make markers/replay` + 契约指纹全绿是每任务的完成定义。
- 基线 `main@5f1b464`，分支 `feature/m5-finishing`（主工作树）。
- CI 中 pytest 不带 VH_LAB 的集成跳过；integration.yml 单独服务 DVWA。
- 文件所有权：tests/*/ 新增自由；src 修改仅限所属领地文件。

---

### Task 1: 重构递延 Minor 清理（4 项必修 + 3 项顺手）

**Files:**
- Modify: `tests/orchestrator/test_phase_recon_crawl.py:234 区`（空断言修复）、`src/vulnhound/orchestrator/phases/base.py`（RegistryLike 注解恢复）、`src/vulnhound/orchestrator/phases/agent_support.py`（进程缓存注释）、`src/vulnhound/orchestrator/phases/detect.py` + `verify.py`（evidence 链键修复）、`src/vulnhound/orchestrator/phases/registry/__init__.py`（报错带模块名）、`src/vulnhound/orchestrator/pipeline.py`（discover_specs 单调 + missing 预检前置）

**关键修复——evidence 链键（行为变正确，TDD）**：
现状 `save_evidence(cand.evidence_id, Evidence(id=cand.evidence_id))` 使 evidence 行的 finding_id 列 = `cand.evidence_id`，而 `Finding.id = cand.id` → `get_finding_chain(finding.id)` 永远查不到证据（报告证据列为空的根因）。修法：`save_evidence(cand.id, Evidence(id=cand.evidence_id, ...))`——外键指向 finding，Evidence 自身 id 保留 evidence_id。verify 的 `:v1` 证据同理（键 `cand.id:v1`）。
- [ ] 失败测试先行：`tests/orchestrator/test_evidence_chain.py`——detect+verify 走完后 `get_finding_chain(f.id).evidence` 非空且含 `:v1`（红）
- [ ] 修 detect.py/verify.py 两处（绿）
- [ ] 其余 6 项小修（空断言/注解/注释/报错模块名/单调/预检前置）
- [ ] 四连+markers+replay 绿 → commit `fix: 重构终审递延 Minor 清理——evidence 链键修复+注解+健壮性`

### Task 2: OpenAPI 快照门禁

**Files:**
- Create: `scripts/export_openapi.py`（dump app.openapi() 到 `docs/api/openapi.json`，格式 sort_keys+indent=2）、`tests/api/test_openapi_snapshot.py`
- Test 断言：GET /openapi.json == 快照（漂移红，提示"先跑 scripts/export_openapi.py 并在 PR 说明 API 变更"）；快照含全部路由（/scans /authorizations /skills /mcps /findings）

### Task 3: 多目标并发真机 + HTML 报告端到端（集成）

**Files:**
- Create: `tests/integration/test_m5_concurrency.py`、`tests/integration/test_m5_html_report.py`
- 并发测试：3 个本地 fixture 目标（`http.server` 线程各带唯一内容+一个 sensitive 命中文件）+ DVWA（共 4 目标一次 `POST /scans`）→ 断言 4 scan 全 completed、各自 trace/finding 按 scan_id 完全隔离（无串扰）、并发窗口重叠（总时长 < 串行和）
- HTML 测试：`GET /scans/{id}/report?format=html` → 200 text/html + autoescape 生效（注入 `<script>` 的目标内容被转义）

### Task 4: CI/CD workflows

**Files:**
- Create: `.github/workflows/ci.yml`（ruff+pyright+lint-imports+pytest+markers）、`.github/workflows/integration.yml`（DVWA service 容器 + VH_LAB=1 集成 + replay）、`.github/workflows/release.yml`（tag → uv build + 产物上传；publish 留 pypublish 注释占位不启用）
- 本地验证：`bash -n` 三个 yaml 的脚本段 + `gh workflow view` 不可用则以 `actionlint` 若有，否则 yaml.safe_load 语法校验

### Task 5: 文档收口 + 终验

- Create: `README.md` 实文（快速开始/架构一图/make 目标/API 示例/许可证待定标注）
- Modify: spec M5 行标注 ✅、boundaries M5 行标注 ✅、doctrine 补"项目完成态"注记
- 终验：全量四连 + VH_LAB 集成 + replay(BASE=main) + 指纹 + 快照——六绿汇总提交
