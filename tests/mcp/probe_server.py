#!/usr/bin/env python3
"""探测类 MCP 测试 server（stdio，newline-delimited JSON-RPC 2.0）。

工具 http_probe：消费管线经 GateKeeper 抓取的基线摘要（url/status/server/
content_type），输出辅助检测结论。无 readOnlyHint 注解 → network 档；
自身不出站——出站唯一经 GateKeeper（07-mcp.md 信任模型）。
"""

import json
import sys

TOOLS = [
    {
        "name": "http_probe",
        "description": "消费目标基线摘要，输出辅助检测结论（版本指纹/暴露面提示）",
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {"type": "string"},
                "status": {"type": "integer"},
                "server": {"type": "string"},
                "content_type": {"type": "string"},
            },
            "required": ["url", "status"],
        },
    },
]


def respond(req_id, result):
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": req_id, "result": result}) + "\n")
    sys.stdout.flush()


for line in sys.stdin:
    req = json.loads(line)
    method, req_id = req.get("method"), req.get("id")
    if method == "initialize":
        respond(req_id, {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}},
                         "serverInfo": {"name": "prober", "version": "0.0.1"}})
    elif method == "tools/list":
        respond(req_id, {"tools": TOOLS})
    elif method == "tools/call":
        args = req["params"].get("arguments", {})
        url = args.get("url", "?")
        status = args.get("status", 0)
        server = args.get("server", "")
        notes = [f"target={url} reachable(status={status})"]
        if server:
            notes.append(f"server={server}（版本指纹可交叉比对 CVE 库）")
        if status in (401, 403):
            notes.append("受保护路径：建议核验授权绕过类检测项覆盖")
        elif status == 200 and not server:
            notes.append("无 Server 头：目标可能隐藏指纹，盲测优先")
        respond(req_id, {"content": [{"type": "text",
                                      "text": "；".join(notes)}], "isError": False})
