"""MCP stdio 客户端：JSON-RPC 2.0（newline-delimited）+ 生命周期（07-mcp.md）。

- initialize 握手（protocolVersion 2024-11-05）→ notifications/initialized → tools/list；
- 调用超时抛 McpUnavailable（不影响 server 状态）；
- 进程崩溃自动重启 1 次，再崩标记 UNAVAILABLE；
- MCP server 是黑盒进程：本层不做授权判断（信任模型在注册确认层）。
"""

import asyncio
import json
import logging
from enum import Enum
from typing import Self

from vulnhound.contracts.errors import PluginError

logger = logging.getLogger(__name__)

PROTOCOL_VERSION = "2024-11-05"


class McpServerStatus(str, Enum):
    AVAILABLE = "available"
    FAILED = "failed"  # 启动/发现失败（工具不入池）
    UNAVAILABLE = "unavailable"  # 崩溃重启后仍不可用


class McpUnavailable(PluginError):
    """MCP 调用不可用（崩溃重启后仍失败等终态原因）。"""


class McpTimeout(PluginError):
    """MCP 调用超时（server 可能仍存活，不改变其状态）。"""


class _ProcessDied(Exception):
    """内部：进程退出 / 管道断裂。"""


class McpStdioClient:
    """单个 MCP server 的 stdio 会话。"""

    def __init__(self, command: list[str], *, call_timeout: float = 30.0,
                 start_timeout: float = 10.0):
        self._command = command
        self._call_timeout = call_timeout
        self._start_timeout = start_timeout
        self._proc: asyncio.subprocess.Process | None = None
        self._next_id = 0
        self._restarted = False
        self._status = McpServerStatus.FAILED

    @property
    def status(self) -> McpServerStatus:
        return self._status

    @property
    def command(self) -> list[str]:
        return self._command

    async def __aenter__(self) -> Self:
        await self.start()
        return self

    async def __aexit__(self, *exc) -> None:
        await self.stop()

    # —— 生命周期 ——

    async def start(self) -> None:
        try:
            self._proc = await asyncio.create_subprocess_exec(
                *self._command,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.DEVNULL,
            )
        except (OSError, ValueError) as e:
            raise PluginError(f"MCP server 启动失败: {e}") from e
        try:
            await self._request(
                "initialize",
                {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {},
                    "clientInfo": {"name": "vulnhound", "version": "0.1.0"},
                },
                timeout=self._start_timeout,
            )
            await self._request("notifications/initialized", notification=True)
            self._status = McpServerStatus.AVAILABLE
        except (PluginError, _ProcessDied) as e:
            self._status = McpServerStatus.FAILED
            await self._kill_proc()
            raise PluginError(f"MCP server 初始化失败: {e}") from e

    async def stop(self) -> None:
        await self._kill_proc()
        if self._status is McpServerStatus.AVAILABLE:
            self._status = McpServerStatus.FAILED

    async def _kill_proc(self) -> None:
        if self._proc is None:
            return
        if self._proc.returncode is None:
            if self._proc.stdin is not None:
                self._proc.stdin.close()  # 让 for-line 循环自然退出
            try:
                await asyncio.wait_for(self._proc.wait(), timeout=5)
            except TimeoutError:
                self._proc.kill()
        self._proc = None

    # —— 协议方法 ——

    async def list_tools(self) -> list[dict]:
        result = await self._request("tools/list", timeout=self._start_timeout)
        return list(result.get("tools", []))

    async def call(self, name: str, args: dict) -> dict:
        """tools/call；超时直接抛；崩溃重启一次再试，仍失败标记不可用。"""
        try:
            return await self._request(
                "tools/call", {"name": name, "arguments": args},
                timeout=self._call_timeout,
            )
        except _ProcessDied:
            if self._restarted:
                self._status = McpServerStatus.UNAVAILABLE
                raise McpUnavailable(f"MCP server 崩溃且重启后仍失败: {name}") from None
            self._restarted = True
            logger.warning("MCP server 崩溃，自动重启一次: %s", self._command)
            await self._kill_proc()
            try:
                await self.start()
                return await self._request(
                    "tools/call", {"name": name, "arguments": args},
                    timeout=self._call_timeout,
                )
            except _ProcessDied as e:
                self._status = McpServerStatus.UNAVAILABLE
                raise McpUnavailable(f"MCP server 崩溃且重启后仍失败: {name}") from e

    # —— JSON-RPC 收发 ——

    async def _request(
        self, method: str, params: dict | None = None, *,
        timeout: float | None = None, notification: bool = False,
    ) -> dict:
        assert self._proc is not None and self._proc.stdin is not None
        if notification:
            await self._write({"jsonrpc": "2.0", "method": method})
            return {}
        self._next_id += 1
        rid = self._next_id
        await self._write({"jsonrpc": "2.0", "id": rid, "method": method,
                           **({"params": params} if params is not None else {})})
        assert self._proc.stdout is not None
        while True:
            try:
                raw = await asyncio.wait_for(self._proc.stdout.readline(), timeout)
            except TimeoutError:
                raise McpTimeout(f"MCP 调用超时（>{timeout}s）: {method}") from None
            if not raw:
                raise _ProcessDied("stdout EOF")
            msg = json.loads(raw)
            if msg.get("id") == rid:
                if "error" in msg:
                    raise PluginError(f"MCP 错误响应: {msg['error']}")
                return msg.get("result", {})

    async def _write(self, payload: dict) -> None:
        assert self._proc is not None and self._proc.stdin is not None
        try:
            self._proc.stdin.write(json.dumps(payload).encode() + b"\n")
            await self._proc.stdin.drain()
        except (BrokenPipeError, ConnectionResetError) as e:
            raise _ProcessDied(str(e)) from e
