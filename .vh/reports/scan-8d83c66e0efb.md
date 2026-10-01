# VulnHound 扫描报告 · 8d83c66e0efb

> 生成时间 2026-10-01T02:38:57.206868+00:00 · 数据与模板分离，叙事可降级。

## 1. 概览

| 项 | 值 |
|---|---|
| 目标 | http://localhost:8080/ |
| 状态 | running |
| 时间窗 | 2026-10-01T02:38:55.383373+00:00 → 2026-10-01T02:38:57.206030+00:00 |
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

- `8d83c66e0efb:e0:sensitive-files:-:12ea8817` · sensitive-files · medium — LLM 未配置：M1 降级研判

### 4.3 完整 trace 索引

| # | 方法 | URL | 状态 | 延迟(ms) | 发起者 | trace id |
|---|---|---|---|---|---|---|
| 1 | GET | http://localhost:8080/ | 302 | 11.0 | probe | `a1bb7774e2f1` |
| 2 | GET | http://localhost:8080/ | 302 | 9.9 | crawler | `ee43bd6d2e36` |
| 3 | GET | http://localhost:8080/login.php | 200 | 26.5 | crawler | `e053b36fd21c` |
| 4 | GET | http://localhost:8080/login.php | 200 | 10.5 | baseline | `9611529bf703` |
| 5 | GET | http://localhost:8080/.git/HEAD | 404 | 6.9 | detector:sensitive-files | `b5fdce0f9dd8` |
| 6 | GET | http://localhost:8080/.git/config | 404 | 9.7 | detector:sensitive-files | `288a693fffdd` |
| 7 | GET | http://localhost:8080/.env | 404 | 10.4 | detector:sensitive-files | `bb9cec42472c` |
| 8 | GET | http://localhost:8080/.env.bak | 404 | 10.8 | detector:sensitive-files | `63be5d3c1372` |
| 9 | GET | http://localhost:8080/phpinfo.php | 302 | 11.2 | detector:sensitive-files | `e390a453d581` |
| 10 | GET | http://localhost:8080/setup.php | 200 | 12.3 | detector:sensitive-files | `c80d90eab725` |
| 11 | GET | http://localhost:8080/server-status | 403 | 11.8 | detector:sensitive-files | `fb7d90f3f153` |
| 12 | GET | http://localhost:8080/backup.sql | 404 | 8.3 | detector:sensitive-files | `45f9b3c0ddea` |
| 13 | GET | http://localhost:8080/db.sql | 404 | 9.5 | detector:sensitive-files | `342ad708286c` |
| 14 | GET | http://localhost:8080/setup.php | 200 | 13.5 | detector:sensitive-files | `1e0861dc01c6` |
