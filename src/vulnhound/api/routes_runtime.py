"""Runtime 状态路由（spec §4 #6）：LLM 连通性 + 四角色配置/降级聚合。"""

from fastapi import APIRouter, Request
from pydantic import BaseModel

from vulnhound.agents.roles import ROLE_NAMES, load_roles
from vulnhound.orchestrator.agent_wiring import LLMEnv

router = APIRouter(prefix="/runtime", tags=["runtime"])

_ROLE_PHASE: dict[str, str] = {
    "recon": "recon",
    "attack": "detect",
    "triage": "triage",
    "report": "report",
}
"""角色主战场 phase（面板角色卡展示用；attack=DETECT/VERIFY 的增强回路）。"""


class RoleBudget(BaseModel):
    max_turns: int
    max_tokens: int


class RoleStatus(BaseModel):
    name: str
    phase: str
    budget: RoleBudget
    degraded: bool


class LlmStatus(BaseModel):
    """connected=配置齐备（VH_LLM_* 三变量全或无）。

    不做主动拨测：面板 5s 轮询下持续 ping 网关只会放大故障面，
    真实连通性由 Agent 首轮调用验证。
    """

    connected: bool
    base_url: str | None = None
    model: str | None = None


class RuntimeStatus(BaseModel):
    llm: LlmStatus
    roles: list[RoleStatus]


@router.get("/status", response_model=RuntimeStatus)
async def runtime_status(request: Request) -> RuntimeStatus:
    """聚合读（无副作用）：env 三变量 + 角色定义 YAML（含 .vh/agents.yaml 覆写）。"""
    cfg = LLMEnv.from_env()
    role_defs = load_roles()
    return RuntimeStatus(
        llm=LlmStatus(connected=cfg is not None,
                      base_url=cfg.base_url if cfg else None,
                      model=cfg.model if cfg else None),
        roles=[
            RoleStatus(
                name=name, phase=_ROLE_PHASE[name],
                budget=RoleBudget(max_turns=role_defs[name].max_turns,
                                  max_tokens=role_defs[name].max_tokens),
                degraded=cfg is None,  # LLM 缺席 → 四角色全降级（05-agents.md）
            )
            for name in ROLE_NAMES if name in role_defs
        ],
    )
