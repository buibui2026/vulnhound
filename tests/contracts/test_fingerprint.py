"""契约指纹：锁 contracts 代码+文档的聚合哈希。

变更契约的正确姿势：独立 PR + CHANGELOG 登记 + 更新 EXPECTED。
指纹红 = 你落后或领先于全局契约，先 rebase/协调，不要硬改。"""
import hashlib
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]  # 锚定仓库根，不依赖运行目录
FILES = sorted(REPO.joinpath("src/vulnhound/contracts").rglob("*.py")) + sorted(
    REPO.joinpath("docs/contracts").rglob("*.md"))
EXPECTED = "a7c6434d4bb1f419"  # 2026-10-01 M6 B线：Store 扩展 agent_events + AgentEventRow；有意变更时随独立 PR 更新


def test_contract_fingerprint_locked():
    h = hashlib.sha256()
    for p in FILES:
        h.update(p.read_bytes())
    assert h.hexdigest()[:16] == EXPECTED, (
        f"契约指纹漂移: {h.hexdigest()[:16]} != {EXPECTED}。"
        "若你是有意变更：独立 PR + contracts/CHANGELOG.md 登记 + 更新 EXPECTED。")
