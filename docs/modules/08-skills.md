# skills — Skill 系统（可挂开源 skill）

> 兼容 Anthropic Agent Skills 格式（SKILL.md），开源 skill 直接安装；运行时按需注入 agent 上下文。

## 职责边界

- **做**：skill 发现/安装/卸载（git URL / 本地路径）、SKILL.md 解析（frontmatter + 正文）、技能索引注入、`load_skill` 按需加载、角色强制挂载配置。
- **不做**：执行 skill 内脚本（只有 agent 显式调用且走 destructive 权限——**安全底线**）。

## 使用方式

```http
POST /skills {"source":"https://github.com/anthropics/skills"}   # 或本地路径
GET /skills
DELETE /skills/<name>
```
（也可直接把 skill 目录放进 skills 目录，效果等同）

安装位置：`~/.vulnhound/skills/`（全局）；项目级 `.vh/skills/` 可覆写。

## 注入策略（防上下文爆炸）

1. 运行时仅将各 skill 的 **name + description** 注入 agent system prompt 作为技能索引；
2. agent 通过 `load_skill(name)` 工具**按需**读全文；
3. 角色配置可强制挂载（如 Triage 默认挂"误报模式库" skill）。

```yaml
# .vh/agents.yaml 示例
triage:
  forced_skills: [false-positive-patterns]
report:
  forced_skills: [report-narrative-style]
```

## 模块 DFD

```mermaid
flowchart LR
    src["git URL / 本地路径"] -->|"POST /skills"| installer(["安装器<br/>拷贝+校验 SKILL.md格式"])
    installer --> disk[("skill 目录<br/>~/.vulnhound/skills · .vh/skills")]
    disk -->|"frontmatter 解析"| index(["技能索引<br/>name+description"])
    index -->|"注入 system prompt"| agents
    agents(["agents"]) -->|"load_skill(name)"| index
    index -->|"skill 全文/引用文件"| agents
```


> 本模块涉及的完整契约定义见 docs/contracts/01-data-contracts.md（SkillMeta/SkillContent）。

## 数据契约

- SKILL.md：YAML frontmatter（name/description 必填）+ markdown 正文；可选 `scripts/`、`references/` 子目录。
- 输出：SkillMeta（索引项）与 SkillContent（全文），供 agents 消费。
- `read_role_overrides(project_root)`：`.vh/agents.yaml` 的唯一解析点（agents 的角色覆写与本模块的 RoleMounts 共用）。
- 注册持久化（M4）：`POST /skills` 安装成功后来源落 `plugin_registrations` 表（kind=skill，spec 记 source）；**索引/加载始终以文件系统为准**（容忍用户手删目录的漂移），注册表只作来源审计。

## 依赖

- 依赖：无核心依赖（git/文件系统操作）。
- 被依赖：`agents`（索引+加载+角色覆写）、`service`（管理用例、`load_skill` 工具装配）。

> **出站边界说明**：安装期的 `git clone`（用户显式发起的 `POST /skills`）属
> 用户操作信任模型（同 MCP server 挂载确认），不经扫描流量的 GateKeeper；
> 运行期对扫描目标的一切出站仍必经门卫。

## 错误处理

格式非法的 skill 拒绝安装并报告原因；运行时加载失败仅影响该 skill（告警，不阻塞）；**脚本永不自动执行**。

## 测试要点

- 装一个开源 SKILL.md 格式 skill 全流程（M4 验收：`tests/skills/fixtures/web-false-positive-patterns`，anthropics/skills 兼容格式）；索引注入内容正确；强制挂载生效（system prompt 含全文，`tests/service/test_plugin_wiring.py`）；非法 frontmatter 拒装；脚本不自动执行的负向测试。

## 关联里程碑

M4（安装/加载 + 1 个开源 skill 实测）✅。
