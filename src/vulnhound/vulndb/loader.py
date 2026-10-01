"""check YAML 加载与 fail-fast 校验（docs/modules/10-vulndb.md）。

非法 YAML 启动即失败：错误信息带文件名与字段路径；
重复 id 拒绝；applies_to 枚举由 CheckDef 的 Literal 校验兜底。
"""

from pathlib import Path

import yaml
from pydantic import ValidationError

from vulnhound.contracts.errors import PluginError
from vulnhound.contracts.vulndb import CheckDef

CHECKS_DIR = Path(__file__).parent / "checks"


def load_checks(directory: Path | None = None) -> list[CheckDef]:
    """加载目录下全部 ``*.yaml`` 为 CheckDef；任何一条非法即整体失败。"""
    base = directory if directory is not None else CHECKS_DIR
    files = sorted(base.glob("*.yaml"))
    if not files:
        raise PluginError(f"check 目录为空或不存在: {base}")

    defs: list[CheckDef] = []
    seen: dict[str, str] = {}
    for f in files:
        try:
            data = yaml.safe_load(f.read_text(encoding="utf-8"))
        except yaml.YAMLError as e:
            raise PluginError(f"{f.name}: YAML 解析失败: {e}") from e
        if not isinstance(data, dict):
            raise PluginError(f"{f.name}: 顶层必须是键值映射")
        try:
            check = CheckDef(**data)
        except ValidationError as e:
            first = e.errors()[0]
            loc = " → ".join(str(part) for part in first["loc"])
            raise PluginError(f"{f.name}: 字段 [{loc}] {first['msg']}") from e
        if check.id in seen:
            raise PluginError(
                f"{f.name}: 重复 check id {check.id!r}（已定义于 {seen[check.id]}）"
            )
        seen[check.id] = f.name
        defs.append(check)
    return defs
