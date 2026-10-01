#!/usr/bin/env bash
# scripts/merge-dryrun.sh —— 当前分支 vs main 的冲突干跑（红信号前移）
# 本机 git 2.49 实测：merge-tree --write-tree 两参形式，退出码 0=干净 / 1=冲突，
# CONFLICT 明细输出在 stdout（非 stderr），故合并两流后再 grep。
set -euo pipefail
BR="${1:-$(git branch --show-current)}"
BASE="${2:-main}"
if git merge-tree --write-tree "$BR" "$BASE" >/tmp/dryrun.out 2>&1; then
  echo "OK: $BR ↔ $BASE 无冲突"; exit 0
else
  echo "CONFLICT: $BR ↔ $BASE"; grep -E "CONFLICT" /tmp/dryrun.out | head; exit 1
fi
