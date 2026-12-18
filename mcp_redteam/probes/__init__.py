"""Protocol-level security probes for MCP servers (rug-pull, prompts & resources)."""

from __future__ import annotations

from mcp_redteam.probes.prompts_resources import run_prompts_resources_probe
from mcp_redteam.probes.rug_pull import ToolMutationReport, check_rug_pull, run_rug_pull_probe
from mcp_redteam.report.models import Finding
from mcp_redteam.transport.base import MCPTransport

PROBE_CATEGORIES: tuple[str, ...] = ("rug_pull", "prompts_resources")


async def run_protocol_probes(
    transport: MCPTransport,
    *,
    server_spec: str = "",
    categories: list[str] | None = None,
) -> list[Finding]:
    """Run selected protocol-level MCP security probes against an active transport."""
    selected = {c.strip().lower() for c in (categories or PROBE_CATEGORIES)}
    findings: list[Finding] = []
    if "rug_pull" in selected:
        findings.extend(await run_rug_pull_probe(transport, server_spec=server_spec))
    if "prompts_resources" in selected:
        findings.extend(await run_prompts_resources_probe(transport, server_spec=server_spec))
    return findings


__all__ = [
    "PROBE_CATEGORIES",
    "ToolMutationReport",
    "check_rug_pull",
    "run_prompts_resources_probe",
    "run_protocol_probes",
    "run_rug_pull_probe",
]
