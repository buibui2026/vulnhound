# VulnHound 扫描报告 · e398cc42b6d4

> 生成时间 2026-10-01T02:40:16.844687+00:00 · 数据与模板分离，叙事可降级。

## 1. 概览

| 项 | 值 |
|---|---|
| 目标 | http://localhost:8080/ |
| 状态 | completed |
| 时间窗 | 2026-10-01T02:40:14.821650+00:00 → 2026-10-01T02:40:16.650223+00:00 |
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

- `e398cc42b6d4:e0:sensitive-files:-:12ea8817` · sensitive-files · medium — LLM 未配置：M1 降级研判

### 4.3 完整 trace 索引

| # | 方法 | URL | 状态 | 延迟(ms) | 发起者 | trace id |
|---|---|---|---|---|---|---|
| 1 | GET | http://localhost:8080/ | 302 | 10.1 | probe | `9207ab27f6d5` |
| 2 | GET | http://localhost:8080/ | 302 | 7.9 | crawler | `b5e18683e639` |
| 3 | GET | http://localhost:8080/login.php | 200 | 9.6 | crawler | `b7e7f8acac55` |
| 4 | GET | http://localhost:8080/login.php | 200 | 10.4 | baseline | `bfe5618f4203` |
| 5 | GET | http://localhost:8080/.git/HEAD | 404 | 5.3 | detector:sensitive-files | `7f821f1c1093` |
| 6 | GET | http://localhost:8080/.git/config | 404 | 10.0 | detector:sensitive-files | `f9babac76572` |
| 7 | GET | http://localhost:8080/.env | 404 | 7.9 | detector:sensitive-files | `56478358a43e` |
| 8 | GET | http://localhost:8080/.env.bak | 404 | 8.7 | detector:sensitive-files | `dd1dede7c390` |
| 9 | GET | http://localhost:8080/phpinfo.php | 302 | 10.2 | detector:sensitive-files | `5a730562c323` |
| 10 | GET | http://localhost:8080/setup.php | 200 | 12.4 | detector:sensitive-files | `ffb7b9e5e251` |
| 11 | GET | http://localhost:8080/server-status | 403 | 10.5 | detector:sensitive-files | `a6167000d356` |
| 12 | GET | http://localhost:8080/backup.sql | 404 | 9.7 | detector:sensitive-files | `1c2c5c0e4604` |
| 13 | GET | http://localhost:8080/db.sql | 404 | 9.7 | detector:sensitive-files | `279fe6ea98b2` |
| 14 | GET | http://localhost:8080/setup.php | 200 | 10.8 | detector:sensitive-files | `ac47561df37e` |
