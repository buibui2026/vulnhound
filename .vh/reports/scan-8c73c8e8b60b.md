# VulnHound 扫描报告 · 8c73c8e8b60b

> 生成时间 2026-10-01T02:40:14.548020+00:00 · 数据与模板分离，叙事可降级。

## 1. 概览

| 项 | 值 |
|---|---|
| 目标 | http://localhost:8080/ |
| 状态 | running |
| 时间窗 | 2026-10-01T02:40:12.728897+00:00 → 2026-10-01T02:40:14.547048+00:00 |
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

- `8c73c8e8b60b:e0:sensitive-files:-:12ea8817` · sensitive-files · medium — LLM 未配置：M1 降级研判

### 4.3 完整 trace 索引

| # | 方法 | URL | 状态 | 延迟(ms) | 发起者 | trace id |
|---|---|---|---|---|---|---|
| 1 | GET | http://localhost:8080/ | 302 | 8.2 | probe | `c39dcced4b9f` |
| 2 | GET | http://localhost:8080/ | 302 | 7.1 | crawler | `44fe2e57bb24` |
| 3 | GET | http://localhost:8080/login.php | 200 | 11.1 | crawler | `76995b879e9c` |
| 4 | GET | http://localhost:8080/login.php | 200 | 10.2 | baseline | `419cc6764960` |
| 5 | GET | http://localhost:8080/.git/HEAD | 404 | 5.4 | detector:sensitive-files | `dd53fa13dc0d` |
| 6 | GET | http://localhost:8080/.git/config | 404 | 9.5 | detector:sensitive-files | `e43096af4083` |
| 7 | GET | http://localhost:8080/.env | 404 | 19.5 | detector:sensitive-files | `81b3cff13b19` |
| 8 | GET | http://localhost:8080/.env.bak | 404 | 6.8 | detector:sensitive-files | `471f42a805ad` |
| 9 | GET | http://localhost:8080/phpinfo.php | 302 | 10.9 | detector:sensitive-files | `36c8f110719e` |
| 10 | GET | http://localhost:8080/setup.php | 200 | 10.6 | detector:sensitive-files | `76ac174244cd` |
| 11 | GET | http://localhost:8080/server-status | 403 | 7.2 | detector:sensitive-files | `08af4e63c167` |
| 12 | GET | http://localhost:8080/backup.sql | 404 | 7.3 | detector:sensitive-files | `aacb118d9b28` |
| 13 | GET | http://localhost:8080/db.sql | 404 | 8.1 | detector:sensitive-files | `63a89d7258cf` |
| 14 | GET | http://localhost:8080/setup.php | 200 | 11.6 | detector:sensitive-files | `4284e68851f9` |
