"""JSON Schema 子集校验器：覆盖内置工具与 MCP inputSchema 所用的关键字。

支持 type / required / properties / enum / items（均为声明式工具 schema 的
通用子集）；返回错误消息（None=通过）。避免为此引入完整 jsonschema 依赖。
"""

from typing import Any

_TYPES = {
    "string": str,
    "integer": int,
    "number": (int, float),
    "boolean": bool,
    "object": dict,
    "array": list,
}


def _check(value: Any, spec: dict, path: str) -> str | None:
    t = spec.get("type")
    if t is not None:
        expected = _TYPES.get(t)
        ok = isinstance(value, expected) if expected else True
        if t in ("integer", "number") and isinstance(value, bool):
            ok = False  # bool 是 int 子类，单列排除
        if not ok:
            return f"{path}: 期望 {t}，实际 {type(value).__name__}"
    if "enum" in spec and value not in spec["enum"]:
        return f"{path}: 值 {value!r} 不在枚举 {spec['enum']}"
    if t == "object" and isinstance(value, dict):
        for key in spec.get("required", []):
            if key not in value:
                return f"{path}: 缺少必填字段 {key}"
        for key, sub in spec.get("properties", {}).items():
            if key in value:
                err = _check(value[key], sub, f"{path}.{key}")
                if err:
                    return err
    if t == "array" and isinstance(value, list) and "items" in spec:
        for i, item in enumerate(value):
            err = _check(item, spec["items"], f"{path}[{i}]")
            if err:
                return err
    return None


def validate_schema(args: dict, schema: dict) -> str | None:
    """校验工具参数是否符合 schema；通过返回 None，否则返回可读错误。"""
    if not isinstance(args, dict):
        return f"参数必须是 object，实际 {type(args).__name__}"
    return _check(args, schema, "args")
