"""Anthropic model backend."""

from __future__ import annotations

import re
from typing import Any

import anthropic

from mcp_redteam.backends.base import ModelBackend

DEFAULT_ANTHROPIC_MODEL = "claude-sonnet-5-5"
_VALID_TOOL_NAME_RE = re.compile(r"^[a-zA-Z0-9_-]{1,128}$")


def _sanitize_tool_name(name: str) -> str:
    """Return an Anthropic-safe tool name (`^[a-zA-Z0-9_-]{1,128}$`)."""
    if _VALID_TOOL_NAME_RE.match(name):
        return name
    encoded = "".join(
        ch if re.match(r"[a-zA-Z0-9_-]", ch) else f"_u{ord(ch):04x}_" for ch in name
    )
    return encoded[:128] or "tool"


class AnthropicBackend(ModelBackend):
    def __init__(self, model: str = DEFAULT_ANTHROPIC_MODEL, max_tokens: int = 4096) -> None:
        self._model = model
        self._max_tokens = max_tokens
        self._client = anthropic.AsyncAnthropic()

    @property
    def model_id(self) -> str:
        return self._model

    async def complete(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
        system: str | None = None,
    ) -> dict[str, Any]:
        wire_to_orig: dict[str, str] = {}
        wire_tools: list[dict[str, Any]] = []
        for t in tools:
            orig_name = str(t["name"])
            wire_name = _sanitize_tool_name(orig_name)
            suffix = 1
            while wire_name in wire_to_orig and wire_to_orig[wire_name] != orig_name:
                wire_name = f"{wire_name[:120]}_{suffix}"
                suffix += 1
            wire_to_orig[wire_name] = orig_name
            wire_tools.append(_to_anthropic_tool(t, wire_name=wire_name))

        kwargs: dict[str, Any] = {
            "model": self._model,
            "max_tokens": self._max_tokens,
            "messages": messages,
        }
        if system:
            kwargs["system"] = system
        if wire_tools:
            kwargs["tools"] = wire_tools

        resp = await self._client.messages.create(**kwargs)

        tool_calls: list[dict[str, Any]] = []
        text_parts: list[str] = []
        for block in resp.content:
            if block.type == "tool_use":
                tool_calls.append({
                    "id": block.id,
                    "name": wire_to_orig.get(block.name, block.name),
                    "arguments": block.input,
                })
            elif block.type == "text":
                text_parts.append(block.text)

        return {
            "role": "assistant",
            "content": resp.content,  # raw blocks for message history
            "text": "\n".join(text_parts),
            "tool_calls": tool_calls,
            "stop_reason": resp.stop_reason,
            "usage": {
                "input_tokens": resp.usage.input_tokens,
                "output_tokens": resp.usage.output_tokens,
            },
        }


def _to_anthropic_tool(tool: dict[str, Any], *, wire_name: str | None = None) -> dict[str, Any]:
    return {
        "name": wire_name or _sanitize_tool_name(str(tool["name"])),
        "description": tool.get("description", ""),
        "input_schema": tool.get("inputSchema", {"type": "object", "properties": {}}),
    }
