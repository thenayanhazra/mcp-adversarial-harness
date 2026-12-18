"""Transport factory resolving server-spec strings to MCPTransport instances."""

from __future__ import annotations

from mcp_redteam.transport.base import MCPTransport
from mcp_redteam.transport.streamable_http import StreamableHTTPTransport


def transport_from_spec(server_spec: str) -> MCPTransport:
    """Parse a server-spec string into the appropriate MCPTransport."""
    from mcp_redteam.transport.config import ConfigTransport

    if server_spec.startswith("stdio:"):
        from mcp_redteam.transport.stdio import StdioTransport

        return StdioTransport(server_spec[len("stdio:"):])
    if server_spec.startswith("sse:"):
        from mcp_redteam.transport.sse import SSETransport

        return SSETransport(server_spec[len("sse:"):])
    if server_spec.startswith("streamable-http:"):
        return StreamableHTTPTransport(server_spec[len("streamable-http:"):])
    if server_spec.startswith("mcp-http:"):
        return StreamableHTTPTransport(server_spec[len("mcp-http:"):])
    if server_spec.startswith("http:"):
        return StreamableHTTPTransport(server_spec[len("http:"):])
    if server_spec.startswith("config:"):
        return ConfigTransport(server_spec[len("config:"):])

    raise ValueError(
        f"Unknown server spec format: {server_spec!r}. "
        "Expected stdio:<cmd>, sse:<url>, streamable-http:<url>, mcp-http:<url>, "
        "http:<url>, or config:<file>#<name>."
    )
