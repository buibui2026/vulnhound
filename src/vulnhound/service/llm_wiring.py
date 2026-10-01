"""LLM 装配（智能系独占领地）：三态 llm 选项 + env 三变量全或无解析。

UNSET=读 env（VH_LLM_BASE_URL/KEY/MODEL 三变量齐才启用，缺任一即降级）/
None=强制降级 / 实例=直接注入（测试可注入，不读开发者 shell）。
显式参数永远优先于 env——M2 任务①（M0 终审 Important-2）语义原样搬移。"""

from collections.abc import Mapping

from vulnhound.contracts.protocols import LLMClient
from vulnhound.orchestrator.agent_wiring import LLMEnv, open_llm_client


def _env_int(env: Mapping[str, str], key: str, default: int) -> int:
    raw = env.get(key, "").strip()
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError:
        return default


class _Unset:
    """llm 参数缺省标记（None 已被"强制降级"占用）。"""

    def __repr__(self) -> str:
        return "UNSET"


UNSET = _Unset()

LLMOption = LLMClient | None | _Unset
"""open_runtime/create_app 的 llm 三态：UNSET=读 env / None=强制降级 / 实例=注入。"""


def resolve_llm(llm: LLMOption, source: Mapping[str, str]) -> LLMClient | None:
    """三态归一：非 UNSET 原样返回；UNSET 按 env 三变量构建（缺席即 None）。"""
    if not isinstance(llm, _Unset):
        return llm
    cfg = LLMEnv.from_env(dict(source))
    return open_llm_client(cfg) if cfg else None
