#!/usr/bin/env bash
# scripts/check-markers.sh —— 冲突标记检查（防带标记提交）
# 排除 .venv（虚拟环境）与 .superpowers（SDD 台账 diff 含标记样本，会误报）
set -euo pipefail
if git grep -lE '^(<<<<<<<|=======|>>>>>>>)' -- . ':!.venv' ':!.superpowers' 2>/dev/null; then
  echo "存在未解决冲突标记"; exit 1
fi
echo "无冲突标记"
