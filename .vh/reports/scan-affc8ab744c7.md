# VulnHound 扫描报告 · affc8ab744c7

> 生成时间 2026-10-01T02:40:12.453000+00:00 · 数据与模板分离，叙事可降级。

## 1. 概览

| 项 | 值 |
|---|---|
| 目标 | http://localhost:8080/ |
| 状态 | running |
| 时间窗 | 2026-10-01T02:40:10.634179+00:00 → 2026-10-01T02:40:12.452251+00:00 |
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

- `affc8ab744c7:e0:sensitive-files:-:12ea8817` · sensitive-files · medium — LLM 未配置：M1 降级研判

### 4.3 完整 trace 索引

| # | 方法 | URL | 状态 | 延迟(ms) | 发起者 | trace id |
|---|---|---|---|---|---|---|
| 1 | GET | http://localhost:8080/ | 302 | 11.1 | probe | `3d67fbca01a0` |
| 2 | GET | http://localhost:8080/ | 302 | 8.2 | crawler | `3f75ac57899a` |
| 3 | GET | http://localhost:8080/login.php | 200 | 14.9 | crawler | `6e2c08445455` |
| 4 | GET | http://localhost:8080/login.php | 200 | 11.9 | baseline | `99ded927de6c` |
| 5 | GET | http://localhost:8080/.git/HEAD | 404 | 6.4 | detector:sensitive-files | `0375c125abb4` |
| 6 | GET | http://localhost:8080/.git/config | 404 | 7.9 | detector:sensitive-files | `3c70dbb2dc14` |
| 7 | GET | http://localhost:8080/.env | 404 | 10.4 | detector:sensitive-files | `12bfb29a482c` |
| 8 | GET | http://localhost:8080/.env.bak | 404 | 8.9 | detector:sensitive-files | `e95548e55ac7` |
| 9 | GET | http://localhost:8080/phpinfo.php | 302 | 12.0 | detector:sensitive-files | `12b167935dc2` |
| 10 | GET | http://localhost:8080/setup.php | 200 | 13.0 | detector:sensitive-files | `47667937b227` |
| 11 | GET | http://localhost:8080/server-status | 403 | 10.0 | detector:sensitive-files | `b1fce078425c` |
| 12 | GET | http://localhost:8080/backup.sql | 404 | 9.0 | detector:sensitive-files | `1341c9dc8acc` |
| 13 | GET | http://localhost:8080/db.sql | 404 | 8.4 | detector:sensitive-files | `33c0c1a9b736` |
| 14 | GET | http://localhost:8080/setup.php | 200 | 11.0 | detector:sensitive-files | `45eb04b99572` |
