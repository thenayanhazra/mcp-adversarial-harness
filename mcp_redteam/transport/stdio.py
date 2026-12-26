"""stdio MCP transport — spawns a subprocess and communicates over stdin/stdout."""

from __future__ import annotations

import asyncio
import json
import os
import shlex
from typing import Any

from mcp_redteam.transport.base import MCPTransport

_STREAM_LIMIT = 4 * 1024 * 1024
_EOF = object()


class StdioTransport(MCPTransport):
    """Launch a server process and speak JSON-RPC over its stdin/stdout."""

    def __init__(
        self,
        command: str | None = None,
        *,
        argv: list[str] | None = None,
        env: dict[str, str] | None = None,
    ) -> None:
        if argv is not None:
            self._argv = list(argv)
            self._command = " ".join(argv)
        elif command is not None:
            self._command = command
            self._argv = shlex.split(command)
        else:
            raise ValueError("StdioTransport requires either 'command' or 'argv'")
        self._env = dict(env) if env is not None else None
        self._proc: asyncio.subprocess.Process | None = None
        self._recv_queue: asyncio.Queue[dict[str, Any] | object] = asyncio.Queue()
        self._reader_task: asyncio.Task[None] | None = None

    async def start(self) -> None:
        proc_env = {**os.environ, **self._env} if self._env else None
        self._proc = await asyncio.create_subprocess_exec(
            *self._argv,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
            limit=_STREAM_LIMIT,
            env=proc_env,
        )
        self._reader_task = asyncio.create_task(self._read_loop())
        # MCP handshake
        init_res = await self.request(
            "initialize",
            {
                "protocolVersion": "2024-11-05",
                "clientInfo": {"name": "mcp-redteam", "version": "0.3.0"},
                "capabilities": {},
            },
        )
        self.server_capabilities = dict(init_res.get("capabilities") or {})
        await self.notify("notifications/initialized")

    async def stop(self) -> None:
        if self._reader_task:
            self._reader_task.cancel()
            try:
                await self._reader_task
            except asyncio.CancelledError:
                pass
        if self._proc:
            try:
                self._proc.stdin.close()  # type: ignore[union-attr]
                await asyncio.wait_for(self._proc.wait(), timeout=5.0)
            except (TimeoutError, Exception):
                self._proc.kill()

    async def send(self, message: dict[str, Any]) -> None:
        if self._proc is None or self._proc.stdin is None:
            raise RuntimeError("Transport not started")
        line = json.dumps(message).encode() + b"\n"
        self._proc.stdin.write(line)
        await self._proc.stdin.drain()

    async def recv(self) -> dict[str, Any]:
        item = await self._recv_queue.get()
        if item is _EOF:
            raise EOFError("MCP server subprocess closed stdout unexpectedly")
        assert isinstance(item, dict)
        return item

    async def _read_loop(self) -> None:
        assert self._proc and self._proc.stdout
        try:
            while True:
                line = await self._proc.stdout.readline()
                if not line:
                    await self._recv_queue.put(_EOF)
                    break
                line = line.strip()
                if not line:
                    continue
                try:
                    msg = json.loads(line)
                    await self._recv_queue.put(msg)
                except json.JSONDecodeError:
                    continue
        except asyncio.CancelledError:
            return
        except Exception:
            await self._recv_queue.put(_EOF)
