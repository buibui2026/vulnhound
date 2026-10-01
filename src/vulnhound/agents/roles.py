"""角色定义：system prompt + 工具白名单 + 强制 skills + 预算（agents/roles/*.yaml）。

角色定义本身也是契约：改角色不改 runtime 代码；项目级 .vh/agents.yaml 可覆写
（forced_skills / system_prompt / max_turns / max_tokens）。
"""

from pathlib import Path

import yaml
from pydantic import BaseModel

from vulnhound.skills.library import RoleMounts

ROLES_DIR = Path(__file__).parent / "roles"
ROLE_NAMES = ("recon", "attack", "triage", "report")


class RoleDef(BaseModel):
    name: str
    system_prompt: str
    tools: list[str]  # 工具白名单（权限标签校验的第一道）
    forced_skills: list[str] = []
    max_turns: int = 8
    max_tokens: int = 12000


def _load_builtin(name: str) -> RoleDef:
    data = yaml.safe_load((ROLES_DIR / f"{name}.yaml").read_text(encoding="utf-8"))
    return RoleDef.model_validate(data)


def load_roles(project_root: Path | None = None) -> dict[str, RoleDef]:
    """加载四角色内置定义；project_root 存在 .vh/agents.yaml 时按角色覆写字段。"""
    roles = {name: _load_builtin(name) for name in ROLE_NAMES}
    if project_root is not None:
        for role_name, override in _project_overrides(project_root).items():
            if role_name in roles:
                roles[role_name] = roles[role_name].model_copy(
                    update={k: v for k, v in override.items() if k in RoleDef.model_fields}
                )
    return roles


def _project_overrides(project_root: Path) -> dict[str, dict]:
    """解析 .vh/agents.yaml 为 {role: {字段: 值}}（forced_skills 走 RoleMounts 同源解析）。"""
    f = project_root / ".vh" / "agents.yaml"
    if not f.is_file():
        return {}
    data = yaml.safe_load(f.read_text(encoding="utf-8")) or {}
    mounts = RoleMounts.from_project(project_root)
    overrides: dict[str, dict] = {}
    for role, cfg in data.items():
        if not isinstance(cfg, dict):
            continue
        override = dict(cfg)
        forced = mounts.forced_for(role)
        if forced:
            override["forced_skills"] = forced
        overrides[role] = override
    return overrides
