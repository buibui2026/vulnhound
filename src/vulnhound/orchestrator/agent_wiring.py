"""LLM 环境配置（M2 任务①）：VH_LLM_* → LLMClient。

service（composition root）按边界表不 import agents；本模块替它持有
OpenAICompatibleClient 的构造知识。三变量任一缺失即整体缺席——降级路径
（M2 任务⑥）靠"None 一路传到底"保证，绝不半配置。
"""

import os
from dataclasses import dataclass

import httpx

from vulnhound.agents.llm import OpenAICompatibleClient

__all__ = ["LLMEnv", "open_llm_client"]


@dataclass(frozen=True)
class LLMEnv:
    """VH_LLM_BASE_URL / VH_LLM_API_KEY / VH_LLM_MODEL 三元组。"""

    base_url: str
    api_key: str
    model: str

    @classmethod
    def from_env(cls, env: dict[str, str] | None = None) -> "LLMEnv | None":
        source = env if env is not None else os.environ
        base_url = source.get("VH_LLM_BASE_URL", "").strip()
        api_key = source.get("VH_LLM_API_KEY", "").strip()
        model = source.get("VH_LLM_MODEL", "").strip()
        if not (base_url and api_key and model):
            return None
        return cls(base_url=base_url, api_key=api_key, model=model)


def open_llm_client(
    cfg: LLMEnv, *, http: httpx.AsyncClient | None = None, timeout: float = 90.0
) -> OpenAICompatibleClient:
    """LLM 客户端用独立 http 连接池：长思考超时（90s）不应共用扫描客户端的 30s。"""
    return OpenAICompatibleClient(
        cfg.base_url, cfg.api_key, cfg.model, timeout=timeout, http=http)
