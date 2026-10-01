#!/usr/bin/env python3
"""echo 型 MCP 测试 server（stdio，newline-delimited JSON-RPC 2.0）。

模式（环境变量 ECHO_MODE）：
- normal（默认）：initialize / tools/list / tools/call 全通。
  工具 echo 带 readOnlyHint 注解（→safe），probe 无注解（→network 默认）。
- crash-on-call：tools/call 时进程直接退出（测崩溃重启一次→标记不可用）。
- slow：tools/call 永不响应（测调用超时）。
"""

import json
import os
import sys

TOOLS = [
    {
        "name": "echo",
        "description": "回显消息",
        "inputSchema": {"type": "object", "properties": {"message": {"type": "string"}},
                        "required": ["message"]},
        "annotations": {"readOnlyHint": True},
    },
    {
        "name": "probe",
        "description": "无注解探测（应默认 network 档）",
        "inputSchema": {"type": "object", "properties": {}},
    },
]

MODE = os.environ.get("ECHO_MODE", "normal")


def respond(req_id, result):
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": req_id, "result": result}) + "\n")
    sys.stdout.flush()


for line in sys.stdin:
    req = json.loads(line)
    method, req_id = req.get("method"), req.get("id")
    if method == "initialize":
        respond(req_id, {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}},
                         "serverInfo": {"name": "echo", "version": "0.0.1"}})
    elif method == "tools/list":
        respond(req_id, {"tools": TOOLS})
    elif method == "tools/call":
        if MODE == "crash-on-call":
            sys.exit(1)
        if MODE == "slow":
            import time
            time.sleep(30)
        name = req["params"]["name"]
        args = req["params"].get("arguments", {})
        if name == "echo":
            respond(req_id, {"content": [{"type": "text",
                                          "text": "echo: " + args.get("message", "")}],
                             "isError": False})
        elif name == "probe":
            respond(req_id, {"content": [{"type": "text", "text": "probed"}],
                             "isError": False})
        else:
            respond(req_id, {"content": [{"type": "text", "text": f"unknown tool: {name}"}],
                             "isError": True})
