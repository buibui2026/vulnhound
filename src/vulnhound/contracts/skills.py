"""技能域契约（docs/contracts/01 §8）：skills 产出、agents 消费的索引与全文类型。"""

from pydantic import BaseModel


class SkillMeta(BaseModel):
    """技能索引项：运行时仅注入 name + description（防上下文爆炸）。"""

    name: str
    description: str


class SkillContent(BaseModel):
    """load_skill 按需加载的全文：SKILL.md 正文 + 可选子目录清单。"""

    meta: SkillMeta
    body: str
    references: list[str] = []  # references/ 下文件名（正文引用，按需读取）
    scripts: list[str] = []  # scripts/ 下文件名（永不自动执行，仅列出）
