"""技能域契约测试：SkillMeta / SkillContent 对齐 docs/contracts/01 §8（技能域）。"""

from vulnhound.contracts.skills import SkillContent, SkillMeta


def test_skill_meta_index_fields():
    m = SkillMeta(name="false-positive-patterns", description="常见误报模式库")
    assert m.name == "false-positive-patterns"


def test_skill_content_defaults():
    c = SkillContent(meta=SkillMeta(name="n", description="d"), body="# 正文\n步骤…")
    assert c.references == [] and c.scripts == []
    full = SkillContent(meta=SkillMeta(name="n", description="d"), body="b",
                        references=["patterns.md"], scripts=["run.sh"])
    assert full.scripts == ["run.sh"]
