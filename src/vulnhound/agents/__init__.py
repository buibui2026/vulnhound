"""agents 模块：AgentSession 循环 + LLMClient 实现 + 四角色（05-agents.md）。"""

from vulnhound.agents.degrade import degrade_output
from vulnhound.agents.llm import OpenAICompatibleClient
from vulnhound.agents.roles import ROLE_NAMES, ROLES_DIR, RoleDef, load_roles
from vulnhound.agents.session import AgentResult, AgentSession

__all__ = [
    "ROLES_DIR",
    "ROLE_NAMES",
    "AgentResult",
    "AgentSession",
    "OpenAICompatibleClient",
    "RoleDef",
    "degrade_output",
    "load_roles",
]
