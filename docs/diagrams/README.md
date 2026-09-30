# 图表索引

全部图表为 Markdown + Mermaid（GitHub / VS Code 直接渲染），**四张图统一采用 DFD 标准图元**：矩形=外部实体、圆角胶囊=加工（P#）、圆柱=数据存储（D#）、带标签箭头=数据流（虚线=证据/次要流）。图例详见 [DFD 图](./dfd-scan-dataflow.md)。

| 文件 | 图型 | 内容 |
|---|---|---|
| [dfd-scan-dataflow.md](./dfd-scan-dataflow.md) | DFD（L0 + L1） | 扫描数据流转：外部实体 / 加工 P1–P7 / 存储 D0–D2 / 数据流 |
| [state-machine.md](./state-machine.md) | 状态流转图（DFD 范式） | 状态=加工、事件=数据流标签、轨迹=scan_events 存储；四条不变量 |
| [scan-lifecycle.md](./scan-lifecycle.md) | 完整生命周期图（DFD 范式） | 一次扫描主链路：加工 P1–P7 串联 + 步骤编号 ①–⑮ + 证据落库 |
| [scan-sequence.md](./scan-sequence.md) | 时序图（DFD 范式） | 全链路时间线：DFD 图元 + 时序编号 ①–㉚，四段读取 |

模块级 DFD 见 [docs/modules/](../modules/) —— 每个模块文档各含一张本模块的输入→加工→输出图，同样遵循上述图元约定。
