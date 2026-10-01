# VulnHound 扫描报告 · c554627eaf2a

> 生成时间 2026-10-01T02:38:46.436681+00:00 · 数据与模板分离，叙事可降级。

## 1. 概览

| 项 | 值 |
|---|---|
| 目标 | http://localhost:8080/ |
| 状态 | running |
| 时间窗 | 2026-10-01T02:38:44.576646+00:00 → 2026-10-01T02:38:46.435872+00:00 |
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

- `c554627eaf2a:e0:sensitive-files:-:12ea8817` · sensitive-files · medium — LLM 未配置：M1 降级研判

### 4.3 完整 trace 索引

| # | 方法 | URL | 状态 | 延迟(ms) | 发起者 | trace id |
|---|---|---|---|---|---|---|
| 1 | GET | http://localhost:8080/ | 302 | 14.8 | probe | `1e164083c91e` |
| 2 | GET | http://localhost:8080/ | 302 | 10.3 | crawler | `8fb83dc6db89` |
| 3 | GET | http://localhost:8080/login.php | 200 | 28.3 | crawler | `fc41b43a01bf` |
| 4 | GET | http://localhost:8080/login.php | 200 | 14.0 | baseline | `20b76dd03154` |
| 5 | GET | http://localhost:8080/.git/HEAD | 404 | 5.6 | detector:sensitive-files | `1e2b20724f28` |
| 6 | GET | http://localhost:8080/.git/config | 404 | 8.9 | detector:sensitive-files | `29fda68055cf` |
| 7 | GET | http://localhost:8080/.env | 404 | 8.0 | detector:sensitive-files | `089a348844be` |
| 8 | GET | http://localhost:8080/.env.bak | 404 | 8.0 | detector:sensitive-files | `e9cf1526882f` |
| 9 | GET | http://localhost:8080/phpinfo.php | 302 | 9.7 | detector:sensitive-files | `ad282308fd50` |
| 10 | GET | http://localhost:8080/setup.php | 200 | 16.8 | detector:sensitive-files | `aac734570e3c` |
| 11 | GET | http://localhost:8080/server-status | 403 | 12.6 | detector:sensitive-files | `98a813c9d9d0` |
| 12 | GET | http://localhost:8080/backup.sql | 404 | 8.6 | detector:sensitive-files | `dbd76365868f` |
| 13 | GET | http://localhost:8080/db.sql | 404 | 7.9 | detector:sensitive-files | `288bfb632e88` |
| 14 | GET | http://localhost:8080/setup.php | 200 | 17.2 | detector:sensitive-files | `384c3dda900a` |
