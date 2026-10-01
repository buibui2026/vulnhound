"""SKILL.md 解析（Anthropic Agent Skills 兼容）：YAML frontmatter + markdown 正文。"""

from pathlib import Path

import yaml

from vulnhound.contracts.errors import PluginError
from vulnhound.contracts.skills import SkillMeta

SKILL_FILE = "SKILL.md"


def parse_skill_md(text: str) -> tuple[SkillMeta, str]:
    """解析 SKILL.md 全文，返回 (meta, body)。格式非法抛 PluginError 并说明原因。"""
    if not text.startswith("---"):
        raise PluginError("SKILL.md 缺少 frontmatter（须以 --- 开始）")
    lines = text[3:].split("\n")
    for i, line in enumerate(lines):
        if line.strip() == "---":  # frontmatter 在首个闭合栏结束，正文中的 --- 不受影响
            break
    else:
        raise PluginError("SKILL.md frontmatter 未闭合（缺少结束 ---）")
    try:
        fields = yaml.safe_load("\n".join(lines[:i])) or {}
    except yaml.YAMLError as e:
        raise PluginError(f"SKILL.md frontmatter YAML 非法: {e}") from e
    if not isinstance(fields, dict):
        raise PluginError("SKILL.md frontmatter 必须是键值对")
    missing = [k for k in ("name", "description") if not fields.get(k)]
    if missing:
        raise PluginError(f"SKILL.md frontmatter 缺少必填字段: {','.join(missing)}")
    meta = SkillMeta(name=str(fields["name"]), description=str(fields["description"]))
    return meta, "\n".join(lines[i + 1 :]).lstrip("\n")


def find_skill_dirs(root: Path) -> list[Path]:
    """发现目录树中所有含 SKILL.md 的技能目录（根自身优先，其次递归子目录）。"""
    if (root / SKILL_FILE).is_file():
        return [root]
    return sorted(p.parent for p in root.rglob(SKILL_FILE) if p.is_file())
