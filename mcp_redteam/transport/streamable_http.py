"""MCP 2025-03-26+ Streamable HTTP transport (single-endpoint JSON-RPC POST + SSE)."""

from __future__ import annotations

import asyncio
import contextlib
import json
from typing import Any

import httpx

from mcp_redteam.transport.base import MCPTransport

PROTOCOL_VERSION = "2025-03-26"
ACCEPT_HEADER = "application/json, text/event-stream"


def _parse_sse_events(text: str) -> list[dict[str, Any]]:
    """Parse JSON-RPC payloads from a text/event-stream response body."""
    messages: list[dict[str, Any]] = []
    data_lines: list[str] = []

    def _flush() -> None:
        if not data_lines:
            return
        raw = "\n".join(data_lines).strip()
        data_lines.clear()
        if not raw:
            return
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError:
            return
        if isinstance(parsed, dict):
            messages.append(parsed)
        elif isinstance(parsed, list):
            messages.extend(item for item in parsed if isinstance(item, dict))

    for line in text.splitlines():
        if not line.strip():
            _flush()
            continue
        if line.startswith("data:"):
            data_lines.append(line[5:].lstrip())
    _flush()
    return messages


class StreamableHTTPTransport(MCPTransport):
    """MCP 2025-03-26+ Streamable HTTP transport over a single endpoint.

    Sends JSON-RPC messages via HTTP POST with ``Accept: application/json, text/event-stream``,
    captures and propagates the ``Mcp-Session-Id`` header across subsequent requests and
    teardown, and handles both ``application/json`` and ``text/event-stream`` responses.
    """

    def __init__(
        self,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        timeout: float = 60.0,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self._url = url
        self._extra_headers = dict(headers or {})
        self._timeout = timeout
        self._external_client = http_client is not None
        self._client: httpx.AsyncClient | None = http_client
        self._recv_queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue()
        self._session_id: str | None = None
        self.server_capabilities: dict[str, Any] = {}

    @property
    def session_id(self) -> str | None:
        return self._session_id

    def _build_headers(self) -> dict[str, str]:
        hdrs: dict[str, str] = {
            "Accept": ACCEPT_HEADER,
            "Content-Type": "application/json",
            **self._extra_headers,
        }
        if self._session_id:
            hdrs["Mcp-Session-Id"] = self._session_id
        return hdrs

    async def _ingest_response(self, resp: httpx.Response) -> None:
        session_hdr = resp.headers.get("Mcp-Session-Id") or resp.headers.get("mcp-session-id")
        if session_hdr:
            self._session_id = session_hdr

        if resp.status_code == 202 or not resp.content:
            return

        ct = resp.headers.get("content-type", "").lower()
        if "text/event-stream" in ct:
            for msg in _parse_sse_events(resp.text):
                await self._recv_queue.put(msg)
        elif "application/json" in ct or resp.content:
            parsed = resp.json()
            if isinstance(parsed, dict):
                await self._recv_queue.put(parsed)
            elif isinstance(parsed, list):
                for item in parsed:
                    if isinstance(item, dict):
                        await self._recv_queue.put(item)

    async def start(self) -> None:
        if self._client is None:
            self._client = httpx.AsyncClient(timeout=self._timeout)

        init_result = await self.request(
            "initialize",
            {
                "protocolVersion": PROTOCOL_VERSION,
                "clientInfo": {"name": "mcp-redteam", "version": "0.2.0"},
                "capabilities": {},
            },
            req_id=0,
        )
        self.server_capabilities = dict(init_result.get("capabilities") or {})
        await self.notify("notifications/initialized")

    async def stop(self) -> None:
        if self._client is not None:
            if self._session_id:
                with contextlib.suppress(Exception):
                    await self._client.delete(
                        self._url,
                        headers={"Mcp-Session-Id": self._session_id, **self._extra_headers},
                    )
            if not self._external_client:
                await self._client.aclose()
                self._client = None

    async def send(self, message: dict[str, Any]) -> None:
        if self._client is None:
            raise RuntimeError("Transport not started")
        resp = await self._client.post(
            self._url,
            json=message,
            headers=self._build_headers(),
        )
        resp.raise_for_status()
        await self._ingest_response(resp)

    async def recv(self) -> dict[str, Any]:
        return await self._recv_queue.get()
