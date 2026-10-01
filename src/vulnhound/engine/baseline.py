"""基线响应采集：对入口按其原始形态发一次请求，作为检测/研判的对比参照。"""

from urllib.parse import urlencode

from vulnhound.contracts.authz import OutboundRequest
from vulnhound.contracts.engine import BaselineResponse, Entry
from vulnhound.contracts.protocols import GateSender
from vulnhound.engine.httpbuild import FORM_CT, form_fields


async def fetch_baseline(
    entry: Entry, send: GateSender, *, scan_id: str = "", initiator: str = "baseline"
) -> BaselineResponse:
    """GET 入口直接请求；带参 POST 入口用表单体（字段默认值）保持形态一致。"""
    body = content_type = None
    if entry.method != "GET" and entry.params:
        body = urlencode(form_fields(entry.params))
        content_type = FORM_CT
    return await send(OutboundRequest(
        url=entry.url, method=entry.method, initiator=initiator,
        scan_id=scan_id, body=body, content_type=content_type,
    ))
