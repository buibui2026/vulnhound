# 图表索引

全部图表为 Markdown + Mermaid（GitHub / VS Code 直接渲染）。**每个图用其标准记法**，不统一为单一范式：

| 文件 | 图型（标准记法） | 内容 |
|---|---|---|
| [dfd-scan-dataflow.md](./dfd-scan-dataflow.md) | 系统上下文图 + 模块分解图（标准组件/分层图） | 图 A 系统边界与外部交互；图 B 分层模块分解 + 模块间数据流（标签=契约对象） |
| [state-machine.md](./state-machine.md) | 状态机图（UML state diagram） | Scan 状态流转：状态/事件迁移、起点终点、自环（phase 推进）、四条不变量 |
| [scan-lifecycle.md](./scan-lifecycle.md) | 流程图（标准 flowchart） | 一次扫描完整生命周期：九步主链路、审批判断菱形、证据落库 |
| [scan-sequence.md](./scan-sequence.md) | 时序图（UML sequence diagram） | 全链路时间线：四段（授权定界/入口发现/检测验证/研判报告）、alt/loop 分支 |

模块级图见 [docs/modules/](../modules/) —— 每个模块文档各含一张本模块的数据流小图（标准流程图记法）；模块解耦图见 [docs/contracts/](../contracts/)（标准组件图）与 [docs/modules/boundaries.md](../modules/boundaries.md)。
