"""load_skill 工具：agent 按需读取 skill 全文（safe 权限，纯读）。"""

from vulnhound.contracts.errors import PluginError
from vulnhound.contracts.protocols import ToolCtx
from vulnhound.contracts.skills import SkillContent
from vulnhound.contracts.tools import Permission, ToolError, ToolResult
from vulnhound.skills.library import SkillLibrary


class LoadSkillTool:
    """实现 Tool 协议（safe）：把 SkillLibrary.load 暴露给 agent。"""

    name = "load_skill"
    description = "按需加载一个已安装技能的 SKILL.md 全文（索引见 system prompt）"
    permission = Permission.SAFE

    def __init__(self, library: SkillLibrary):
        self._lib = library
        self.parameters = {
            "type": "object",
            "properties": {"name": {"type": "string", "description": "技能名（来自索引）"}},
            "required": ["name"],
        }

    async def run(self, args: dict, ctx: ToolCtx) -> ToolResult:
        try:
            content: SkillContent = self._lib.load(args["name"])
        except PluginError as e:
            return ToolResult(ok=False, content=str(e),
                              error=ToolError(code="execution", message=str(e)))
        text = content.body
        extras = []
        if content.references:
            extras.append(f"references/: {', '.join(content.references)}")
        if content.scripts:
            extras.append(f"scripts/: {', '.join(content.scripts)}（脚本不会自动执行）")
        if extras:
            text += "\n\n" + "\n".join(extras)
        return ToolResult(ok=True, content=text)
