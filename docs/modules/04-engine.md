# engine — 扫描引擎（确定性核心）

> 快、可复现、便宜的部分：爬虫、检测器、验证器。无 LLM 依赖 —— 拔掉 agents 照常工作。

## 职责边界

- **做**：入口发现（crawler）、payload 注入与规则匹配（detectors）、低影响 POC 复核（verifiers）、基线响应采集。
- **不做**：研判与误报过滤（agents 的）、授权判断（authguard 的，但所有出站经它）、报告叙事（report 的）。

## 三个子组件

### 1. crawler（入口发现）

自研轻量爬虫（httpx + selectolax；不用 scrapy——要可控、能过 AuthGuard 的窄爬虫）。

- 广度优先；**同源限制**（外域只记不爬——授权边界）；深度/页数上限可配（默认 depth=3, max_pages=200）。
- 抽取：链接（URL+参数）、表单（method/action/fields）、上传点、登录表单识别；cookie 会话保持。
- 产出：`SiteMap`（入口集合 Entry：url/method/params/type…）。

### 2. detectors（检测器 ×7，统一接口）

```python
class Detector(Protocol):
    check_id: str
    async def detect(self, entry: Entry, baseline: Response, ctx: ScanCtx) -> list[CandidateFinding]
```

| check | 检测逻辑 | 验证逻辑 |
|---|---|---|
| sqli-error | SQL 报错正则集（MySQL/PG/SQLite/MSSQL） | `AND 1=1` vs `AND 1=2` 差异 + 报错二次确认 |
| sqli-blind-time | `SLEEP(5)` 延时对比基线 | 重放 ≥2 次多数决 |
| xss-reflected | 随机 canary 反射位置检测（body/attr/JS 上下文） | canary 回显且未编码 |
| cmd-injection | `; echo <canary>` 等回显 | canary 回显；时间型备选 |
| file-inclusion | 路径穿越读已知文件 | 内容特征匹配 |
| file-upload | 上传探测文件 | 上传后访问验证（**destructive，需显式授权**） |
| sensitive-files | 字典 GET（.git/HEAD、.env、备份） | 状态码+内容指纹双判定 |

### 3. verifiers（独立验证接口）

```python
class Verifier(Protocol):
    async def verify(self, candidate: CandidateFinding) -> Verdict  # confirmed/refuted/inconclusive
```

低影响原则：无害 canary、最小延时、能清理则清理。verified 才进 triage。

## 模块 DFD

```mermaid
flowchart LR
    orch(["orchestrator"]) -->|"phase 指令"| crawl(["爬虫 Crawler"])
    guard(["AuthGuard 放行"]) --> crawl
    crawl -->|"同源请求"| target["目标站点"]
    target -->|"响应"| crawl
    crawl -->|"SiteMap (Entry[])"| det(["检测器 ×7"])
    vulndb[("vulndb check YAML")] -->|"payload 集+规则"| det
    det -->|"候选 finding"| ver(["验证器"])
    ver -->|"已验证 finding"| orch
    det -.->|"http_trace 证据"| db[("store")]
```


> 本模块涉及的完整契约定义见 docs/contracts/02-seam-protocols.md §1-§2（Detector/Verifier）+ 01（Entry/SiteMap/CandidateFinding/Verdict）。

## 数据契约

- 输入：`Entry + baseline Response + ScanCtx`（授权范围/会话/限速器）。
- 输出：`CandidateFinding`（check_id/entry/evidence 引用/置信标记）——纯数据，agent 与报告均可消费。

## 错误处理

单请求幂等重试 → 检测器级熔断（连续 N 失败暂停该检测器并记录）→ 上抛 orchestrator 置 failed。时间盲注类严格 timeout，避免拖死扫描。

## 测试要点

- 检测器对 **mock 响应** 的判定单测（报错样例/延时模拟/编码样例）；验证器多数决逻辑；熔断阈值；DVWA low 集成验收 7/7 confirmed（M3）。

## 关联里程碑

M1（crawler + sensitive-files 竖切）、M3（全家桶 + Attack agent 增强）。
