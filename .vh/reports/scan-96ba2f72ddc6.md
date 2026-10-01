# VulnHound 扫描报告 · 96ba2f72ddc6

> 生成时间 2026-10-01T02:40:30.086056+00:00 · 数据与模板分离，叙事可降级。

## 1. 概览

| 项 | 值 |
|---|---|
| 目标 | http://localhost:8080/ |
| 状态 | running |
| 时间窗 | 2026-10-01T02:40:28.263417+00:00 → 2026-10-01T02:40:30.085270+00:00 |
| 出站请求数 | 14 |
| 状态分布 | needs_review=1 |

**风险分布（confirmed）**：无 confirmed 发现
## 2. 风险总览（按严重度）

- 无 confirmed 发现

## 3. 漏洞详情

## 4. 附录

### 4.1 未授权未执行的检测项（透明性）

- （无——请求的检测项均获授权）

### 4.2 needs_review 清单

- `96ba2f72ddc6:e0:sensitive-files:-:12ea8817` · sensitive-files · medium — LLM 未配置：M1 降级研判

### 4.3 完整 trace 索引

| # | 方法 | URL | 状态 | 延迟(ms) | 发起者 | trace id |
|---|---|---|---|---|---|---|
| 1 | GET | http://localhost:8080/ | 302 | 12.5 | probe | `142668b9a0c9` |
| 2 | GET | http://localhost:8080/ | 302 | 9.0 | crawler | `8173e7fbe367` |
| 3 | GET | http://localhost:8080/login.php | 200 | 37.2 | crawler | `f3e662f9f44a` |
| 4 | GET | http://localhost:8080/login.php | 200 | 13.7 | baseline | `c24019dd4256` |
| 5 | GET | http://localhost:8080/.git/HEAD | 404 | 7.0 | detector:sensitive-files | `4a3fc12c885a` |
| 6 | GET | http://localhost:8080/.git/config | 404 | 8.9 | detector:sensitive-files | `532b9d6b05ac` |
| 7 | GET | http://localhost:8080/.env | 404 | 8.9 | detector:sensitive-files | `edad29fd180f` |
| 8 | GET | http://localhost:8080/.env.bak | 404 | 9.2 | detector:sensitive-files | `035b0ed9b917` |
| 9 | GET | http://localhost:8080/phpinfo.php | 302 | 9.7 | detector:sensitive-files | `c4af8a3cf3ac` |
| 10 | GET | http://localhost:8080/setup.php | 200 | 11.5 | detector:sensitive-files | `88292a1de8e8` |
| 11 | GET | http://localhost:8080/server-status | 403 | 8.6 | detector:sensitive-files | `8530ddffdb04` |
| 12 | GET | http://localhost:8080/backup.sql | 404 | 9.5 | detector:sensitive-files | `d181170f8e97` |
| 13 | GET | http://localhost:8080/db.sql | 404 | 10.3 | detector:sensitive-files | `89a854021dfd` |
| 14 | GET | http://localhost:8080/setup.php | 200 | 13.9 | detector:sensitive-files | `8d0507bacff3` |
