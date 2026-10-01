# 汇合点采用注册制 Adapter，拒绝特性编辑共享管线类

---
status: accepted
date: 2026-10-01
---

M2/M3/M4 三条特性线并行时，`orchestrator/pipeline.py` 与 `service/runtime.py` 被三线同时重写（每对分支交集都含 pipeline.py；M1 按模块切分的四线核心文件撞车为 0），汇合日变成三方手术式融合。根因是三层叠加：**切分维度错位**（横切特性被当作并行单位）、**汇合点是浅模块**（单类 424 行，接口随特性线性膨胀，无子接缝）、**缺全局协议**（无文件所有权/合并顺序/契约先行）。

**决定**：汇合点重构为注册制——`orchestrator/phases/` 下每 phase 一个 `PhaseHandler` Adapter 文件 + `registry.py` 追加式注册面（唯一允许的共享编辑），共享状态收进显式 `ScanContext`；`runtime` 拆 `llm_wiring / login_wiring / plugins_wiring` 各自独占。此后横切特性并行 = **各加自己独占的文件 + 一行注册**，物理上不可能再撞。配套全局协议：并行卡必须带"独占文件/共享追加面/禁改文件"三列；契约变更独立先行 PR + CHANGELOG + 指纹锁定；先完成先合、后完成必 rebase；CI 加 merge-tree 冲突干跑。

## Considered Options

- **维持浅大类 + 特性串行**：零重构成本，但每个横切特性都排队，并行窗口消失；且 pipeline.py 继续膨胀。
- **特性分支共享编辑 + 更强评审**：不解决物理冲突，只加重汇合日人力。
- **注册制 Adapter（选定）**：一次性重构成本（7 个 phase 文件迁移），换取此后所有特性并行的零冲突接入。

## Consequences

- pipeline.py 成为深模块：小接口（execute(task)），不再因特性而改；新 phase = 新文件 + 一行注册。
- `registry.py`、契约文档、`test_importable` 属共享追加面——只许追加，不许改写他人条目。
- 契约（contracts/）变更是全局事件：任何分支改契约必须独立 PR 先行合入，CHANGELOG 记录，各线测试锁契约指纹。
- 本次重构本身即该方法论的第一次自我应用：7 个 phase 文件是 7 个零冲突新文件，每任务独占。
