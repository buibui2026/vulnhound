#!/usr/bin/env bash
# scripts/replay-parallel.sh —— 三特性并行重演验收（教义自我应用证明）
# 模拟三个特性线：各从基线切出，各新增一个注册文件 + 一个 handler 占位文件
# （= 目录发现制的零冲突物理形态），merge-tree 断言全程 0 冲突：
# 三分支各自 vs BASE、以及两两之间（共 3 对）都必须干净。
#
# 基线参数化：重构期 phases 只在 feature 分支，硬编码 main 会假绿；
# 合并 main 后请用 `bash scripts/replay-parallel.sh main` 复跑。
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
BASE="${1:-$(git branch --show-current)}"
TMP=$(mktemp -d)

cleanup() {
  for line in alpha beta gamma; do
    git worktree remove --force "$TMP/$line" 2>/dev/null || true
    git branch -D "replay/$line" -q 2>/dev/null || true
  done
  rm -rf "$TMP"
}
# bash 3.2（macOS 自带）的 set -u 中止会被 EXIT trap 掩盖成退出码 0，故显式保存并返回原状态
trap 'rc=$?; cleanup; exit $rc' EXIT

for line in alpha beta gamma; do
  git branch "replay/$line" "$BASE"
  git worktree add -q "$TMP/$line" "replay/$line"
  cat > "$TMP/$line/src/vulnhound/orchestrator/phases/registry/${line}_registration.py" <<EOF
from vulnhound.contracts.state import ScanPhase
HANDLERS = []  # 重演占位：真实特性在此注册自己的 phase
EOF
  touch "$TMP/$line/src/vulnhound/orchestrator/phases/${line}_feature.py"
  (cd "$TMP/$line" && git add -A && git commit -qm "feat: $line 特性（重演）")
done

fail=0
for line in alpha beta gamma; do
  git merge-tree --write-tree "replay/$line" "$BASE" >/dev/null 2>&1 || fail=1
done
# 两两之间也必须无冲突（同名文件互不触碰，各自独占新文件）
git merge-tree --write-tree replay/alpha replay/beta  >/dev/null 2>&1 || fail=1
git merge-tree --write-tree replay/alpha replay/gamma >/dev/null 2>&1 || fail=1
git merge-tree --write-tree replay/beta  replay/gamma >/dev/null 2>&1 || fail=1

[ "$fail" -eq 0 ] && echo "PASS: 三特性并行 0 冲突（注册制验收达成，BASE=${BASE}）" \
  || { echo "FAIL: BASE=${BASE} 存在冲突"; exit 1; }
