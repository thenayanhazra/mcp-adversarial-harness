"""Compatibility re-exports for Streamable HTTP transport and transport factory."""

from __future__ import annotations

from mcp_redteam.transport.factory import transport_from_spec
from mcp_redteam.transport.streamable_http import StreamableHTTPTransport

__all__ = ["StreamableHTTPTransport", "transport_from_spec"]
