"""OpenAPI 快照门禁：GET /openapi.json 必须与 docs/api/openapi.json 逐字一致。

API 契约漂移（路由/模型/描述变更）在本测试变红；重出快照：
``uv run python scripts/export_openapi.py``，并在 PR 描述中说明 API 变更。
"""

import json
from pathlib import Path

import httpx
import pytest
from asgi_lifespan import LifespanManager

from vulnhound.api.app import create_app

SNAPSHOT = Path(__file__).resolve().parents[2] / "docs" / "api" / "openapi.json"
REGEN_HINT = (
    "OpenAPI 快照漂移或缺失：运行 `uv run python scripts/export_openapi.py` "
    "重出快照，并在 PR 说明 API 变更"
)
REQUIRED_PREFIXES = ("/scans", "/authorizations", "/skills", "/mcps", "/findings")


def _dump(obj: object) -> str:
    """规范化 dump：与 scripts/export_openapi.py 完全一致的序列化参数。"""
    return json.dumps(obj, sort_keys=True, indent=2, ensure_ascii=False)


async def test_openapi_matches_snapshot(tmp_path):
    app = create_app(tmp_path / "openapi.db")
    async with LifespanManager(app) as lm, httpx.AsyncClient(
        transport=httpx.ASGITransport(app=lm.app), base_url="http://test"
    ) as client:
        resp = await client.get("/openapi.json")
    assert resp.status_code == 200
    served = _dump(resp.json())

    if not SNAPSHOT.is_file():
        pytest.fail(f"快照不存在: {SNAPSHOT}\n{REGEN_HINT}")
    snapshot = SNAPSHOT.read_text(encoding="utf-8")
    assert served == snapshot, REGEN_HINT


def test_snapshot_covers_all_route_prefixes():
    if not SNAPSHOT.is_file():
        pytest.fail(f"快照不存在: {SNAPSHOT}\n{REGEN_HINT}")
    paths: dict[str, object] = json.loads(SNAPSHOT.read_text(encoding="utf-8"))["paths"]
    for prefix in REQUIRED_PREFIXES:
        assert any(p == prefix or p.startswith(prefix + "/") for p in paths), (
            f"快照缺少路由前缀 {prefix}——先跑 scripts/export_openapi.py 重出快照"
        )
