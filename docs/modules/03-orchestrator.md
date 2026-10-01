# orchestrator — 编排层（状态机 + 调度器）

> 全系统唯一同时知道"引擎"和"agent"两个子系统的模块。决定"现在该谁干活"，自己不干活。

## 职责边界

- **做**：ScanStateMachine（状态迁移规则与不变量执行）、phase 推进（recon→crawl→analyze→detect→verify→triage→report）、TargetScheduler（多目标并发：队列 + asyncio semaphore，默认 3）、断点恢复（scan.phase）、retest 编排。
- **不做**：任何 HTTP 出站（那是 engine 经 authguard 做的）、任何 LLM 调用（那是 agents 做的）。

## 状态机（详见图表）

顶级状态：`created / awaiting_approval / rejected / authorized / running / paused / failed / cancelled / completed / retesting`。迁移规则见 [状态机图](../diagrams/state-machine.md)。

```python
class ScanStateMachine:
    # 迁移表驱动；每次迁移在事务内：更新 scan.state/phase + 写 scan_events
    def transition(self, scan_id, event: ScanEvent) -> ScanState  # 非法迁移抛 IllegalTransition

class TargetScheduler:
    def submit(self, scan_id: str, *, retest: bool = False) -> None  # 入队即后台任务
    async def wait(self, scan_id: str) -> None      # 等该 scan 本轮调度结束（测试/关停用）
    async def recover(self) -> list[str]            # 重启恢复：running→paused；孤儿重新入队
    async def shutdown(self) -> None                # 取消在跑（下次启动 recover 接管）
    # 并发 = asyncio.Semaphore（默认 3 可配）；phase 推进经 PhaseExecutor 接缝
```

## 模块 DFD

```mermaid
flowchart LR
    svc(["service"]) -->|"建 scan / 状态操作"| sm(["ScanStateMachine<br/>迁移表+不变量"])
    sm -->|"状态/事件落库"| db[("store: scans·scan_events")]
    sched(["TargetScheduler<br/>队列+semaphore"]) -->|"phase 指令"| engine(["engine"])
    sched -->|"phase 指令"| agents(["agents"])
    engine -->|"候选/已验证 finding"| sched
    agents -->|"判定/叙事结果"| sched
    sm <-->|"phase 推进"| sched
```


> 本模块涉及的完整契约定义见 docs/contracts/02-seam-protocols.md §7（状态机纯函数迁移表）。

## 数据契约

- 对上（service）：`ScanHandle / ScanState / ScanSnapshot`。
- 对下（engine/agents）：phase 指令 + 上下文（SiteMap、候选集、授权范围）——**engine 与 agents 互相不知道对方**。

## 不变量（本模块硬编码执行）

A：authorized 之前不允许出站（与 AuthGuard 双保险）；B：迁移只在此发生且事务内落事件；断点恢复=回到 scan.phase。

## 错误处理

- phase 内异常 → scan 置 `failed` 并保留上下文（可 retry 回断点）；单目标失败不影响其他目标（故障隔离）；进程重启 → 运行中 scan 置 `paused`。

## 测试要点

- **状态迁移矩阵全组合测试**（合法/非法）；崩溃恢复模拟（杀进程后 resume）；3 目标并发互不干扰；加一个假 phase 不改状态机代码（解耦回归）。

## 关联里程碑

M1（状态机 v1 + 单目标）、M5（并发调度 + retest）。
