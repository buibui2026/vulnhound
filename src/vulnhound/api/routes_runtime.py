"""Runtime 状态与 LLM 配置路由（spec §4 #6 + 面板可配置增强）。"""

from fastapi import APIRouter, Request
from pydantic import BaseModel

from vulnhound.agents.roles import ROLE_NAMES, load_roles
from vulnhound.orchestrator.agent_wiring import LLMEnv, open_llm_client

router = APIRouter(prefix="/runtime", tags=["runtime"])

_ROLE_PHASE: dict[str, str] = {
    "recon": "recon",
    "attack": "detect",
    "triage": "triage",
    "report": "report",
}
"""角色主战场 phase（面板角色卡展示用；attack=DETECT/VERIFY 的增强回路）。"""

# —— 运行时 LLM 配置（仅内存，不入库/日志/trace；重启回退 env）——
_runtime_llm: LLMEnv | None = None


class RoleBudget(BaseModel):
    max_turns: int
    max_tokens: int


class RoleStatus(BaseModel):
    name: str
    phase: str
    budget: RoleBudget
    degraded: bool


class LlmStatus(BaseModel):
    connected: bool
    base_url: str | None = None
    model: str | None = None
    source: str = "env"  # env / panel / none


class RuntimeStatus(BaseModel):
    llm: LlmStatus
    roles: list[RoleStatus]


class LlmConfigInput(BaseModel):
    """面板提交的 LLM 配置（api_key 仅存内存，永不持久化）。"""

    base_url: str
    api_key: str
    model: str


def _effective_llm() -> tuple[LLMEnv | None, str]:
    """运行时面板配置优先于 env。返回 (cfg, source)。"""
    if _runtime_llm is not None:
        return _runtime_llm, "panel"
    cfg = LLMEnv.from_env()
    return cfg, "env" if cfg else "none"


@router.get("/status", response_model=RuntimeStatus)
async def runtime_status(request: Request) -> RuntimeStatus:
    cfg, source = _effective_llm()
    role_defs = load_roles()
    return RuntimeStatus(
        llm=LlmStatus(connected=cfg is not None,
                      base_url=cfg.base_url if cfg else None,
                      model=cfg.model if cfg else None,
                      source=source),
        roles=[
            RoleStatus(
                name=name, phase=_ROLE_PHASE[name],
                budget=RoleBudget(max_turns=role_defs[name].max_turns,
                                  max_tokens=role_defs[name].max_tokens),
                degraded=cfg is None,
            )
            for name in ROLE_NAMES if name in role_defs
        ],
    )


@router.put("/llm-config", status_code=200)
async def update_llm_config(cfg: LlmConfigInput,
                            request: Request) -> dict[str, str]:
    """面板设置 LLM 配置——仅内存，重启后回退 env。"""
    global _runtime_llm
    # 用户常填完整 URL（含 /chat/completions）——自动剥掉，客户端会自行追加
    clean_url = cfg.base_url.strip().removesuffix("/chat/completions").rstrip("/")
    env = LLMEnv(base_url=clean_url,
                 api_key=cfg.api_key.strip(),
                 model=cfg.model.strip())
    if not (env.base_url and env.api_key and env.model):
        return {"status": "rejected", "reason": "三字段均必填"}
    _runtime_llm = env
    # 热更新 runtime + executor 的 llm 引用
    runtime = getattr(request.app.state, "runtime", None)
    new_client = open_llm_client(env)
    if runtime:
        if hasattr(runtime, "_llm"):
            runtime._llm = new_client
        # executor._deps.llm 是 handlers 实际消费的引用
        executor = getattr(runtime, "scheduler", None)
        if executor and hasattr(executor, "_executor"):
            deps = getattr(executor._executor, "_deps", None)
            if deps is not None:
                deps.llm = new_client
    return {"status": "ok",
            "base_url": env.base_url,
            "model": env.model,
            "key_hint": f"{env.api_key[:4]}…{env.api_key[-4:]}"}


@router.delete("/llm-config", status_code=200)
async def clear_llm_config(request: Request) -> dict[str, str]:
    """清除面板配置，回退 env。"""
    global _runtime_llm
    _runtime_llm = None
    runtime = getattr(request.app.state, "runtime", None)
    env_cfg = LLMEnv.from_env()
    fallback = open_llm_client(env_cfg) if env_cfg else None
    if runtime:
        if hasattr(runtime, "_llm"):
            runtime._llm = fallback
        executor = getattr(runtime, "scheduler", None)
        if executor and hasattr(executor, "_executor"):
            deps = getattr(executor._executor, "_deps", None)
            if deps is not None:
                deps.llm = fallback
    return {"status": "cleared"}
