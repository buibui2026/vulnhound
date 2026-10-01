# VulnHound

Web 外部站点漏洞扫描系统：多 agent 架构，确定性引擎 + LLM 研判，全程授权管控。本词汇表收录项目专有语汇（架构语汇 + 扫描域语汇），通用编程概念不收。

## 架构语汇

**汇合点（Convergence Point）**:
编排层中 engine 与 agents 两个子系统唯一相遇的位置（orchestrator）。特性在此以注册制接入，而非编辑。
_Avoid_: 集成层、中间层

**接缝（Seam）**:
可以不改原处代码而改变行为的位置；模块接口所在之地。六个稳定接缝见 docs/contracts/02。
_Avoid_: 边界（与 DDD 语境混淆）

**Adapter**:
在接缝处满足某接口的具体实现，描述其填充的角色位（如某个 PhaseHandler）。
_Avoid_: 组件、插件（插件专指 mcp/skill）

**变更原因（Reason to Change）**:
一类需求变更的归因。模块划分与并行切分的判据：一起变的聚在一起，不一起变的必须分开。
_Avoid_: 职责（太泛）、功能

**独占文件（Owned File）**:
并行窗口内仅其 owner 线可修改的文件。一个文件同一时间只有一个写入者。

**共享追加面（Append-Only Shared Surface）**:
任何线可追加、不可改写他人条目的文件：registry.py、契约文档、契约测试注册表。

**契约指纹（Contract Fingerprint）**:
对 contracts/ 目录计算的版本标识。各线测试锁定指纹，漂移即红——表示落后于全局契约。

**深模块（Deep Module）**:
小接口背后藏大量行为的模块。汇合点必须是深模块。

## 扫描域语汇

**检测（Detect）**:
确定性引擎对入口发 payload 并做规则匹配，产出候选（允许假阳性）。
_Avoid_: 扫描（泛指整个流程时用"扫描"）

**验证（Verify）**:
对候选做低影响 POC 复核（无害 canary、最小延时、多数决重放）。

**研判（Triage）**:
LLM agent 对已验证 finding 定级：confirmed / false_positive / needs_review，附判定理由。

**门卫（GateKeeper）**:
全系统唯一出站口（AuthGuard）：授权校验 → 检测项白名单 → 限速 → 先落 trace → 发包。
_Avoid_: 网关、代理

**审批单（Approval Request）**:
human-in-loop 授权卡点展示物：目标 + 范围 + 检测项 + 有效期。

**候选（Candidate）**:
规则命中即产生的 finding 前身，带证据引用；经验证与研判后才成为报告条目。
