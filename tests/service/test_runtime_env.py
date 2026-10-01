"""M2 任务①：runtime env 全量接线（VH_DB_PATH/VH_CI/VH_TARGET_RATE/VH_LLM_*）。"""

from vulnhound.service.runtime import open_runtime

ENV = {
    "VH_DB_PATH": "",
    "VH_CI": "",
    "VH_TARGET_RATE": "",
    "VH_LLM_BASE_URL": "",
    "VH_LLM_API_KEY": "",
    "VH_LLM_MODEL": "",
}


def _env(**over):
    e = dict(ENV)
    e.update({k: str(v) for k, v in over.items()})
    return e


def _guard(rt):
    return rt.scheduler._executor._deps.keeper


async def test_env_db_path_rate_ci_and_llm(tmp_path):
    db = tmp_path / "env.db"
    rt = await open_runtime(env=_env(
        VH_DB_PATH=str(db), VH_CI=1, VH_TARGET_RATE=42,
        VH_LLM_BASE_URL="http://llm/v1", VH_LLM_API_KEY="sk-x",
        VH_LLM_MODEL="test-model"))
    try:
        assert rt.store._db_path == db  # VH_DB_PATH 生效
        guard = _guard(rt)
        assert guard._default_rate == 42  # VH_TARGET_RATE
        assert guard._ci is True  # VH_CI
        assert rt.scheduler._executor._deps.llm is not None  # VH_LLM_* 三变量齐
    finally:
        await rt.aclose()


async def test_llm_partial_config_degrades_to_none(tmp_path):
    """三变量缺一（MODEL）→ llm=None（降级路径，M2 任务⑥前置）。"""
    rt = await open_runtime(
        db_path=tmp_path / "t.db",
        env=_env(VH_LLM_BASE_URL="http://llm/v1", VH_LLM_API_KEY="sk-x"))
    try:
        assert rt.scheduler._executor._deps.llm is None
    finally:
        await rt.aclose()


async def test_explicit_llm_overrides_env(tmp_path):
    class Marker:
        async def complete(self, messages, *, tools=None, model=None,
                           max_tokens=None):
            raise AssertionError("不应被调用")

    marker = Marker()
    rt = await open_runtime(db_path=tmp_path / "t.db", llm=marker, env=_env())
    try:
        assert rt.scheduler._executor._deps.llm is marker
    finally:
        await rt.aclose()


async def test_explicit_none_forces_degrade(tmp_path):
    """llm=None 显式降级：即便 env 配了 LLM 也不用（测试可强制走降级路径）。"""
    rt = await open_runtime(
        db_path=tmp_path / "t.db", llm=None,
        env=_env(VH_LLM_BASE_URL="http://llm/v1", VH_LLM_API_KEY="sk-x",
                 VH_LLM_MODEL="m"))
    try:
        assert rt.scheduler._executor._deps.llm is None
    finally:
        await rt.aclose()


async def test_defaults_without_env(tmp_path):
    """env 全空 → 默认速率 5 / 关 CI / 无 LLM（M0 行为不破）。"""
    rt = await open_runtime(db_path=tmp_path / "d.db", env=_env())
    try:
        guard = _guard(rt)
        assert guard._default_rate == 5 and guard._ci is False
        assert rt.scheduler._executor._deps.llm is None
    finally:
        await rt.aclose()
