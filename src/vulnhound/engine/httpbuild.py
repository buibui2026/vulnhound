"""engine 内部共享：确定性 canary、payload 注入、出站请求构造。

只依赖 contracts；所有出站对象都带 initiator/check_id/scan_id 归因，
检测器不自建 HTTP 客户端（唯一出站口经 ctx.send）。
"""

import hashlib
from collections.abc import Sequence
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from vulnhound.contracts.authz import OutboundRequest
from vulnhound.contracts.engine import Entry, Param
from vulnhound.contracts.protocols import EngineCtx

FORM_CT = "application/x-www-form-urlencoded"


def derived_canary(seed: str, width: int = 12) -> str:
    """确定性 canary：同 seed 同值（检测器纯函数语义），形如 vh4f9a2c1d0e2。"""
    return "vh" + hashlib.sha256(seed.encode()).hexdigest()[:width]


def digest8(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()[:8]


def origin_of(url: str) -> str:
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}"


def set_query_param(url: str, name: str, value: str) -> str:
    """替换 url 中 name 的值（无则追加），其余参数原样保留。"""
    parts = urlsplit(url)
    pairs = [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True) if k != name]
    pairs.append((name, value))
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(pairs), parts.fragment))


def query_param_value(url: str, name: str) -> str | None:
    for k, v in parse_qsl(urlsplit(url).query, keep_blank_values=True):
        if k == name:
            return v
    return None


def form_fields(params: list[Param], override: dict[str, str] | None = None) -> list[tuple[str, str]]:
    """表单字段名值对：Param.value 兜底空串，override 覆盖注入目标；文件字段另走 multipart。"""
    ov = override or {}
    return [
        (p.name, ov.get(p.name, p.value if p.value is not None else ""))
        for p in params
        if p.value_type != "file"
    ]


def build_request(
    ctx: EngineCtx,
    entry: Entry,
    *,
    url: str | None = None,
    body: str | None = None,
    content_type: str | None = None,
    initiator: str | None = None,
) -> OutboundRequest:
    """构造带完整归因的出站请求（GET 型 payload 编码进 url，POST 型放 body）。"""
    return OutboundRequest(
        url=url if url is not None else entry.url,
        method=entry.method,
        check_id=ctx.check.id,
        initiator=initiator or f"detector:{ctx.check.id}",
        scan_id=ctx.scan_id,
        body=body,
        content_type=content_type,
    )


def inject_for_entry(ctx: EngineCtx, entry: Entry, param: Param, value: str) -> OutboundRequest:
    """把 value 注入 param：query 进 URL，form/body 进表单体，其余字段原样保留。"""
    if param.location == "query" or entry.method == "GET":
        return build_request(ctx, entry, url=set_query_param(entry.url, param.name, value))
    fields = form_fields(entry.params, override={param.name: value})
    return build_request(ctx, entry, body=urlencode(fields), content_type=FORM_CT)


def multipart_request(
    ctx: EngineCtx,
    entry: Entry,
    *,
    filename: str,
    content: str,
    file_field: str,
    initiator: str | None = None,
) -> OutboundRequest:
    """构造 multipart 上传请求：普通字段原值编入，探测文件走 file_field。"""
    boundary = f"----vulnhound{digest8(filename + content)}"
    lines: list[str] = []
    for name, value in form_fields(entry.params):
        lines += [f"--{boundary}", f'Content-Disposition: form-data; name="{name}"', "", value]
    lines += [
        f"--{boundary}",
        f'Content-Disposition: form-data; name="{file_field}"; filename="{filename}"',
        "Content-Type: application/octet-stream",
        "",
        content,
        f"--{boundary}--",
        "",
    ]
    return build_request(
        ctx, entry, body="\r\n".join(lines),
        content_type=f"multipart/form-data; boundary={boundary}", initiator=initiator,
    )


def injectable_params(entry: Entry, applies_to: Sequence[str]) -> list[Param]:
    """入口上的可注入参数：query_param ↔ location=query；form_field ↔ form/body。"""
    out = []
    for p in entry.params:
        if "query_param" in applies_to and p.location == "query" or "form_field" in applies_to and p.location in ("form", "body"):
            out.append(p)
    return out


def entry_type_applies(entry: Entry, applies_to: Sequence[str]) -> bool:
    """entry_type 级适用（upload/url 等形态型检测）。"""
    return entry.entry_type in applies_to
