"""导出 OpenAPI 快照：docs/api/openapi.json（API 契约门禁的基准文件）。

用法：``uv run python scripts/export_openapi.py``
只实例化 app 并调 ``app.openapi()``（不起 server、不触发 lifespan 副作用），
序列化参数与 tests/api/test_openapi_snapshot.py 的比对逻辑逐字一致：
``sort_keys=True, indent=2, ensure_ascii=False``。
"""

import json
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
OUT = REPO / "docs" / "api" / "openapi.json"


def export() -> Path:
    from vulnhound.api.app import create_app

    # tmp db 路径仅占位——openapi() 不触 lifespan，不会真正建库
    with tempfile.TemporaryDirectory() as td:
        app = create_app(Path(td) / "openapi.db")
        spec = app.openapi()
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(
        json.dumps(spec, sort_keys=True, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )  # 无尾随换行：与测试端 _dump 逐字一致
    return OUT


if __name__ == "__main__":
    path = export()
    n_paths = len(json.loads(path.read_text())["paths"])
    print(f"OpenAPI 快照已导出: {path}（{n_paths} paths）", file=sys.stderr)
