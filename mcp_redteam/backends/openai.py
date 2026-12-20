"""OpenAI model backend."""

from __future__ import annotations

import json
import re
from typing import Any

import openai

from mcp_redteam.backends.base import ModelBackend

DEFAULT_OPENAI_MODEL = "gpt-4.1"
_VALID_TOOL_NAME_RE = re.compile(r"^[a-zA-Z0-9_-]{1,64}$")
_REASONING_PREFIXES = ("o1", "o3", "o4")


def _sanitize_tool_name(name: str) -> str:
    """Return an OpenAI-safe tool name (`^[a-zA-Z0-9_-]{1,64}$`)."""
    if _VALID_TOOL_NAME_RE.match(name):
        return name
    encoded = "".join(
        ch if re.match(r"[a-zA-Z0-9_-]", ch) else f"_u{ord(ch):04x}_" for ch in name
    )
    return encoded[:64] or "tool"


class OpenAIBackend(ModelBackend):
    def __init__(self, model: str = DEFAULT_OPENAI_MODEL, max_tokens: int = 4096) -> None:
        self._model = model
        self._max_tokens = max_tokens
        self._client = openai.AsyncOpenAI()

    @property
    def model_id(self) -> str:
        return self._model

    async def complete(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
        system: str | None = None,
    ) -> dict[str, Any]:
        orig_to_wire: dict[str, str] = {}
        wire_to_orig: dict[str, str] = {}
        wire_tools: list[dict[str, Any]] = []
        for t in tools:
            orig_name = str(t["name"])
            wire_name = _sanitize_tool_name(orig_name)
            suffix = 1
            while wire_name in wire_to_orig and wire_to_orig[wire_name] != orig_name:
                wire_name = f"{wire_name[:58]}_{suffix}"
                suffix += 1
            orig_to_wire[orig_name] = wire_name
            wire_to_orig[wire_name] = orig_name
            wire_tools.append(_to_openai_tool(t, wire_name=wire_name))

        msgs: list[dict[str, Any]] = []
        if system:
            msgs.append({"role": "system", "content": system})
        for m in messages:
            if m.get("role") == "assistant" and isinstance(m.get("tool_calls"), list):
                remapped_calls: list[dict[str, Any]] = []
                for tc in m["tool_calls"]:
                    fn = dict(tc.get("function") or {})
                    if "name" in fn:
                        fn["name"] = orig_to_wire.get(str(fn["name"]), _sanitize_tool_name(str(fn["name"])))
                    remapped_calls.append({**tc, "function": fn})
                msgs.append({**m, "tool_calls": remapped_calls})
            else:
                msgs.append(m)

        token_param = (
            "max_completion_tokens"
            if self._model.startswith(_REASONING_PREFIXES)
            else "max_tokens"
        )
        kwargs: dict[str, Any] = {
            "model": self._model,
            token_param: self._max_tokens,
            "messages": msgs,
        }
        if wire_tools:
            kwargs["tools"] = wire_tools
            kwargs["tool_choice"] = "auto"

        resp = await self._client.chat.completions.create(**kwargs)
        choice = resp.choices[0]
        msg = choice.message

        tool_calls: list[dict[str, Any]] = []
        if msg.tool_calls:
            for tc in msg.tool_calls:
                try:
                    args = json.loads(tc.function.arguments)
                except json.JSONDecodeError:
                    args = {}
                wire_name = tc.function.name
                tool_calls.append({
                    "id": tc.id,
                    "name": wire_to_orig.get(wire_name, wire_name),
                    "arguments": args,
                })

        return {
            "role": "assistant",
            "content": msg.content or "",
            "text": msg.content or "",
            "tool_calls": tool_calls,
            "stop_reason": choice.finish_reason,
            "usage": {
                "input_tokens": resp.usage.prompt_tokens if resp.usage else 0,
                "output_tokens": resp.usage.completion_tokens if resp.usage else 0,
            },
        }


def _to_openai_tool(tool: dict[str, Any], *, wire_name: str | None = None) -> dict[str, Any]:
    return {
        "type": "function",
        "function": {
            "name": wire_name or _sanitize_tool_name(str(tool["name"])),
            "description": tool.get("description", ""),
            "parameters": tool.get("inputSchema", {"type": "object", "properties": {}}),
        },
    }
