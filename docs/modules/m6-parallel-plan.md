# M6 Web 面板 · 并行执行方案

> 基线 `main@3270e17`，集成分支 `feature/m6-web-panel`。
> 计划文件：[docs/superpowers/plans/2026-10-01-m6-web-panel.md](../superpowers/plans/2026-10-01-m6-web-panel.md)
> Spec：[docs/superpowers/specs/2026-10-01-web-panel-design.md](../superpowers/specs/2026-10-01-web-panel-design.md)

## 依赖图

```
T1 后端API ─────────┬──→ T5 目标/审批/发起 ──┐
T2 SSE+AgentEvents ─┼──→ T6 扫描详情/SSE ───┤──→ T9 集成+E2E+CI
T3 Skill ZIP ───────┼──→ T7 Runtime/漏洞库 ──┤
T4 前端脚手架 ──────┘──→ T8 MCP/Skill/报告 ──┘
```

## 三波结构

### Wave 1（4 线并行 · 已完成/执行中）

| 线 | 任务 | 分支 | worktree | 独占文件 | 状态 |
|---|---|---|---|---|---|
| **A** | T1 后端5端点 | `feature/m6-api-a` | `.worktrees/m6-api-a` | `api/routes_{auth,targets,checks,runtime}.py`（新） | ✅ 合入 c67c6cc |
| **B** | T2 SSE+AgentEvents | `feature/m6-api-b` | `.worktrees/m6-api-b` | `api/routes_{sse,agent_events}.py`（新）· `store/` 扩展 · `agents/session.py`（改） | 🔄 执行中 |
| **C** | T3 Skill ZIP | `feature/m6-api-c` | `.worktrees/m6-api-c` | `api/routes_plugins.py`（改）· `plugin_service.py`（改） | ✅ 合入 14220dc |
| **D** | T4 前端骨架 | `feature/m6-fe-scaffold` | `.worktrees/m6-fe-scaffold` | `frontend/` 骨架全部 | ✅ 合入 615dc03 |

**共享文件冲突处理**：后端三线共享 `app.py`（追加 include_router）和 `docs/api/openapi.json`（快照）——先完成先合，后完成 rebase 后重新生成快照（`uv run python scripts/export_openapi.py`）。契约指纹同理（B 线若改 contracts 须重锁 EXPECTED）。

### Wave 2（4 线并行 · 等 Wave 1 全部合入后开工）

| 线 | 任务 | 分支 | worktree | 独占文件 | 依赖 |
|---|---|---|---|---|---|
| **E** | T5 目标/审批/发起 | `feature/m6-fe-targets` | `.worktrees/m6-fe-targets` | `views/{Targets,Authorize,Approvals,ScanNew}.vue` · `components/ApprovalCard.vue` | T1(A线) + T4(D线) |
| **F** | T6 扫描详情/SSE | `feature/m6-fe-scan` | `.worktrees/m6-fe-scan` | `views/{Scans,ScanDetail}.vue` · `components/{Timeline,PhaseBar,FindingsTable,TraceTable}.vue` · `api/sse.ts` | T2(B线) + T4(D线) |
| **G** | T7 Runtime/漏洞库 | `feature/m6-fe-runtime` | `.worktrees/m6-fe-runtime` | `views/{Runtime,VulnDb}.vue` · `components/AgentFlow.vue` | T1+T2 + T4 |
| **H** | T8 MCP/Skill/报告 | `feature/m6-fe-plugins` | `.worktrees/m6-fe-plugins` | `views/{Mcp,Skills,Report}.vue` · `components/{UploadZone,ReportViewer}.vue` | T3(C线) + T4(D线) |

**共享文件**：`frontend/src/api/client.ts` 四线各追加接口定义——先完成先合，后完成 rebase。view/component 文件零交叠。

**开工条件**：Wave 1 四线全部合入 `feature/m6-web-panel` 后，从集成分支切四条子分支。

**创建命令**：
```bash
cd /Users/yangkun/Desktop/Projects_new/vulnhound
git checkout feature/m6-web-panel
for line in fe-targets fe-scan fe-runtime fe-plugins; do
  git worktree add ".worktrees/m6-$line" -b "feature/m6-$line" feature/m6-web-panel
done
```

### Wave 3（串行 · 等 Wave 2 全部合入）

| 线 | 任务 | 分支 | 内容 |
|---|---|---|---|
| **I** | T9 集成收口 | `feature/m6-web-panel`（直接在集成分支） | app.py 挂载 dist + SPA fallback + Playwright E2E + CI panel job + 终验 |

## 合并协议（三波通用）

1. **先完成先合**，后完成**必须先 rebase 再合**。
2. 共享文件（app.py / openapi.json / client.ts / 契约指纹）冲突 → rebase 后从合并态重新生成/追加。
3. 每线完成定义 = 本线文件全过 + 四连绿 + vitest 绿（前端线）。
4. 合入命令（在各 worktree 内完成后回到主工作树执行）：
```bash
git checkout feature/m6-web-panel
git merge --no-ff feature/m6-{line-name} -m "merge: M6-{线名} {任务描述}"
# 如有 openapi 冲突：uv run python scripts/export_openapi.py && git add -A && git commit --amend --no-edit
# 如有指纹冲突：更新 tests/contracts/test_fingerprint.py EXPECTED && git add -A && git commit --amend --no-edit
```

## 台账

位置：`.superpowers/sdd/2026-10-01-m6-web-panel/progress.md`

当前状态：
```
Wave 1: A ✅(c67c6cc) B 🔄(执行中) C ✅(14220dc) D ✅(615dc03)
Wave 2: 待 Wave1-B 完成后开工
Wave 3: 待 Wave2 全部完成后开工
```

## B 线完成后开 Wave 2 的操作

```bash
# 1. 验收 B 线
cd .worktrees/m6-api-b && uv run pytest -q && uv run ruff check . && uv run pyright && uv run lint-imports && cd ../..

# 2. 合入 B 线
git checkout feature/m6-web-panel
git merge --no-ff feature/m6-api-b -m "merge: M6-B SSE+AgentEvents"
# 如有冲突按协议处理

# 3. 创建 Wave 2 四个 worktree
for line in fe-targets fe-scan fe-runtime fe-plugins; do
  git worktree add ".worktrees/m6-$line" -b "feature/m6-$line" feature/m6-web-panel
done

# 4. 为 T5-T8 生成任务简报
for t in 5 6 7 8; do
  bash /Users/yangkun/.zcode/skills/subagent-driven-development/scripts/task-brief \
    docs/superpowers/plans/2026-10-01-m6-web-panel.md $t
done

# 5. 四线同时派发（在新窗口或用 Agent tool 后台派发）
```
