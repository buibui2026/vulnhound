---
name: web-false-positive-patterns
description: Web 漏洞误报模式库——WAF 拦截页/软 403/通用错误页特征比对方法，triage 角色判定前必读
---

# Web 漏洞误报模式库

## WAF 拦截页特征

响应与基线仅长度差 + 关键字替换（如 "blocked"/"security"），状态码 403/406，
多为拦截页而非漏洞。比对步骤：

1. 取 baseline.body_digest 与候选响应 digest 差异长度 < 2KB
2. 检查响应头 `X-WAF`/`Server` 是否变化
3. 重放无害 canary 请求：若同样被改写 → 误报

## 软 403 / 通用错误页

返回 200 但 body 为站点通用错误模板（导航/页脚完整），
`content-length` 与基线接近而关键 payload 回显缺失 → 按误报处理。

## 时间盲注抖动

>2 次重放多数决不满足时判 needs_review，不判 confirmed。
