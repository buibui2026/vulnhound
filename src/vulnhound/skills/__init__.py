"""skills 模块：SKILL.md 兼容的技能安装/索引/加载（08-skills.md）。

只读文本、永不执行脚本；跨模块类型走 contracts.skills。
"""

from vulnhound.skills.library import (
    GLOBAL_DEFAULT,
    RoleMounts,
    SkillLibrary,
    read_role_overrides,
)
from vulnhound.skills.parse import parse_skill_md
from vulnhound.skills.tool import LoadSkillTool

__all__ = ["GLOBAL_DEFAULT", "LoadSkillTool", "RoleMounts", "SkillLibrary",
           "parse_skill_md", "read_role_overrides"]
