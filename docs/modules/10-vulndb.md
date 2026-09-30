# vulndb — 漏洞库（数据与逻辑分离）

> 每类漏洞一个 YAML（数据），检测/验证引擎类通过字段绑定（逻辑）。加漏洞 = 加 YAML（必要时配一个类），报告/授权展示/调度全自动跟随。

## 职责边界

- **做**：check YAML 定义与加载校验、给 detector/verifier 提供工厂绑定、给授权审批提供"检测项目录"、给报告提供修复建议与参考链接。
- **不做**：检测/验证的执行逻辑（engine 的）、payload 的实际构造细节（detector 内模板化）。

## check YAML 结构

```yaml
id: sqli-error                 # 唯一标识（授权清单引用它）
name: SQL注入（报错型）
severity: high                 # critical/high/medium/low
cwe: CWE-89
applies_to: [query_param, form_field]        # 适用入口类型
payloads:                                    # payload 模板集（可参数化）
  - "'"
  - "1' AND '1'='1"
  - "1' AND '1'='2"
detector: detectors.sqli.ErrorBasedDetector   # 绑定引擎类（入口点字符串）
verifier: verifiers.sqli.ErrorBasedVerifier
remediation: |                               # 修复建议模板（报告直接用）
  使用参数化查询或 ORM；禁止拼接 SQL；最小化数据库账号权限…
references:
  - https://owasp.org/www-community/attacks/SQL_Injection
```

## MVP 七条

`sqli-error / sqli-blind-time / xss-reflected / cmd-injection / file-inclusion / file-upload / sensitive-files`（各条检测/验证逻辑见 [engine 模块](./04-engine.md) 表格）。

## 模块 DFD

```mermaid
flowchart LR
    files[("check YAML ×7<br/>src/vulnhound/vulndb/")] -->|"启动时加载+schema 校验"| loader(["加载器/注册表"])
    loader -->|"check 定义+payload 集"| det(["engine detectors"])
    loader -->|"verify 绑定"| ver(["engine verifiers"])
    loader -->|"检测项目录（审批单展示）"| auth(["auth 授权清单"])
    loader -->|"severity/CWE/修复建议/参考"| report(["report 报告"])
    newyaml["新增 check YAML"] -.->|"热加入（不改代码）"| files
```


> 本模块涉及的完整契约定义见 docs/contracts/01-data-contracts.md §7（CheckDef 全 schema）。

## 数据契约

- `CheckDef`（pydantic）：id/name/severity/cwe/applies_to/payloads/detector/verifier/remediation/references。
- 校验规则：id 唯一；detector/verifier 入口点必须可解析且实现了对应协议（启动时 fail-fast）；applies_to 枚举受限。

## 依赖

- 依赖：无（最底层定义）。
- 被依赖：`engine`（工厂）、`auth`（目录）、`report`（文案）。

## 错误处理

非法 YAML 启动即失败（fail-fast，带文件名与字段路径）；重复 id 拒绝；未知 applies_to 拒绝。

## 测试要点

- YAML 加载校验矩阵（缺字段/坏枚举/重复 id/不可解析入口点）；七条 check 全量加载快照测试；"新增一条 YAML 不改任何代码"的扩展性测试。

## 关联里程碑

M1（首条 sensitive-files）、M3（七条全量）。
