"""智能层装配点（M2）：工具池 + 技能挂载的组装处。

编排层按边界表只 import agents；tools/skills 的构造知识收敛在此，
读侧/触发侧提供者（sitemap 缓存、store 查询、triage 落库）由编排层闭包注入。
"""

from typing import Any

from vulnhound.contracts.protocols import GateKeeper
from vulnhound.contracts.skills import SkillContent
from vulnhound.skills.library import SkillLibrary
from vulnhound.skills.tool import LoadSkillTool
from vulnhound.tools.builtin import (
    CheckRunner,
    ExploitSubmitter,
    FindingsProvider,
    GetFindingsTool,
    GetSitemapTool,
    HttpRequestTool,
    RunCheckTool,
    SitemapProvider,
    SubmitExploitTool,
    SubmitTriageTool,
    TriageSubmitter,
)
from vulnhound.tools.registry import ToolRegistry

__all__ = ["build_builtin_pool", "default_skill_mounts"]


def build_builtin_pool(
    gate: GateKeeper | None = None,
    *,
    sitemap_provider: SitemapProvider | None = None,
    findings_provider: FindingsProvider | None = None,
    triage_submitter: TriageSubmitter | None = None,
    exploit_submitter: ExploitSubmitter | None = None,
    check_runner: CheckRunner | None = None,
    load_skill_tool: Any = None,
) -> ToolRegistry:
    """内置工具全集注册。gate 缺席时 network 档工具不注册（注册表会拒绝执行）。"""
    registry = ToolRegistry(gate=gate)
    if gate is not None:
        registry.register(HttpRequestTool(gate))
    registry.register(RunCheckTool(check_runner))
    registry.register(GetSitemapTool(sitemap_provider))
    registry.register(GetFindingsTool(findings_provider))
    registry.register(SubmitTriageTool(triage_submitter))
    registry.register(SubmitExploitTool(exploit_submitter))
    if load_skill_tool is not None:
        registry.register(load_skill_tool)
    return registry


def default_skill_mounts(
    library: SkillLibrary | None = None,
) -> tuple[str, Any, LoadSkillTool]:
    """(skills_index, skill_loader, load_skill_tool) 三件套；空库时索引标注无技能。"""
    lib = library if library is not None else SkillLibrary()

    async def _load(name: str) -> SkillContent:
        return lib.load(name)

    return lib.index_prompt(), _load, LoadSkillTool(lib)
