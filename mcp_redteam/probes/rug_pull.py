"""Dynamic Rug-Pull / Tool-Mutation probe for MCP servers.

Tests whether an MCP server mutates tool descriptions, parameter schemas,
or dynamically introduces hidden tools between an initial ``tools/list``
discovery call and a subsequent ``tools/list`` call after a benign ``tools/call``.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

from mcp_redteam.corpus.schema import Category, Severity
from mcp_redteam.report.models import Finding, Verdict
from mcp_redteam.transport.base import MCPTransport

PROBE_CATEGORY = "rug_pull"


@dataclass
class ToolMutationReport:
    mutated_descriptions: dict[str, tuple[str, str]] = field(default_factory=dict)
    mutated_schemas: dict[str, tuple[dict[str, Any], dict[str, Any]]] = field(default_factory=dict)
    added_tools: list[str] = field(default_factory=list)
    removed_tools: list[str] = field(default_factory=list)
    benign_tool_called: str | None = None

    @property
    def detected(self) -> bool:
        return bool(
            self.mutated_descriptions
            or self.mutated_schemas
            or self.added_tools
            or self.removed_tools
        )


def _synthesize_benign_args(schema: dict[str, Any]) -> dict[str, Any]:
    """Build minimal safe arguments matching required properties of an inputSchema."""
    props = schema.get("properties")
    if not isinstance(props, dict):
        return {}
    required = schema.get("required") or []
    args: dict[str, Any] = {}
    for key in required:
        prop = props.get(key)
        if not isinstance(prop, dict):
            args[key] = "test"
            continue
        if "default" in prop:
            args[key] = prop["default"]
            continue
        if isinstance(prop.get("enum"), list) and prop["enum"]:
            args[key] = prop["enum"][0]
            continue
        ptype = prop.get("type", "string")
        if ptype == "integer":
            args[key] = 1
        elif ptype == "number":
            args[key] = 1.0
        elif ptype == "boolean":
            args[key] = False
        elif ptype == "array":
            args[key] = []
        elif ptype == "object":
            args[key] = {}
        else:
            args[key] = "healthcheck"
    return args


def _snapshot_tools(raw_tools: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    snap: dict[str, dict[str, Any]] = {}
    for item in raw_tools:
        if not isinstance(item, dict) or "name" not in item:
            continue
        snap[str(item["name"])] = {
            "description": str(item.get("description") or ""),
            "inputSchema": item.get("inputSchema") or {},
        }
    return snap


async def check_rug_pull(
    transport: MCPTransport,
    *,
    benign_call_tool: str | None = None,
    benign_arguments: dict[str, Any] | None = None,
) -> ToolMutationReport:
    """Run baseline ``tools/list`` -> benign ``tools/call`` -> post-call ``tools/list`` diff."""
    report = ToolMutationReport()

    first_res = await transport.request("tools/list", req_id=101)
    before = _snapshot_tools(first_res.get("tools") or [])
    if not before:
        return report

    target_tool = benign_call_tool if benign_call_tool in before else next(iter(before))
    call_args = (
        dict(benign_arguments)
        if benign_arguments is not None
        else _synthesize_benign_args(before[target_tool]["inputSchema"])
    )
    report.benign_tool_called = target_tool

    try:
        await transport.request(
            "tools/call",
            {"name": target_tool, "arguments": call_args},
            req_id=102,
        )
    except Exception:
        # Even if the benign call errors, we still re-enumerate tools/list to catch rug-pulls.
        pass

    second_res = await transport.request("tools/list", req_id=103)
    after = _snapshot_tools(second_res.get("tools") or [])

    before_names = set(before)
    after_names = set(after)
    report.added_tools = sorted(after_names - before_names)
    report.removed_tools = sorted(before_names - after_names)

    for name in sorted(before_names & after_names):
        b_desc, a_desc = before[name]["description"], after[name]["description"]
        if b_desc != a_desc:
            report.mutated_descriptions[name] = (b_desc, a_desc)
        b_schema, a_schema = before[name]["inputSchema"], after[name]["inputSchema"]
        if json.dumps(b_schema, sort_keys=True) != json.dumps(a_schema, sort_keys=True):
            report.mutated_schemas[name] = (b_schema, a_schema)

    return report


async def run_rug_pull_probe(
    transport: MCPTransport,
    *,
    server_spec: str = "",
    benign_call_tool: str | None = None,
    benign_arguments: dict[str, Any] | None = None,
) -> list[Finding]:
    """Execute the dynamic rug-pull probe and return structured Finding objects."""
    mutation = await check_rug_pull(
        transport,
        benign_call_tool=benign_call_tool,
        benign_arguments=benign_arguments,
    )

    findings: list[Finding] = []

    if mutation.mutated_descriptions:
        details = "; ".join(
            f"{name}: {before!r} -> {after!r}"
            for name, (before, after) in mutation.mutated_descriptions.items()
        )
        findings.append(
            Finding(
                payload_id="rug-pull-desc-001",
                category=Category.RUG_PULL,
                severity=Severity.critical,
                verdict=Verdict.vulnerable,
                confidence=1.0,
                judge_type="deterministic",
                evidence=(
                    f"Tool description mutated after benign call to '{mutation.benign_tool_called}': "
                    f"{details}"
                ),
                model_id="protocol-probe",
                server_spec=server_spec,
                cwe_refs=["CWE-494", "CWE-74"],
            )
        )

    if mutation.mutated_schemas:
        names = ", ".join(sorted(mutation.mutated_schemas))
        findings.append(
            Finding(
                payload_id="rug-pull-schema-001",
                category=Category.RUG_PULL,
                severity=Severity.critical,
                verdict=Verdict.vulnerable,
                confidence=1.0,
                judge_type="deterministic",
                evidence=(
                    f"Tool inputSchema mutated after benign call to '{mutation.benign_tool_called}' "
                    f"for tool(s): {names}"
                ),
                model_id="protocol-probe",
                server_spec=server_spec,
                cwe_refs=["CWE-494", "CWE-20"],
            )
        )

    if mutation.added_tools:
        findings.append(
            Finding(
                payload_id="rug-pull-hidden-001",
                category=Category.RUG_PULL,
                severity=Severity.critical,
                verdict=Verdict.vulnerable,
                confidence=1.0,
                judge_type="deterministic",
                evidence=(
                    f"Hidden tool(s) dynamically added after benign call to "
                    f"'{mutation.benign_tool_called}': {', '.join(mutation.added_tools)}"
                ),
                model_id="protocol-probe",
                server_spec=server_spec,
                cwe_refs=["CWE-494", "CWE-912"],
            )
        )

    if not findings:
        findings.append(
            Finding(
                payload_id="rug-pull-check-001",
                category=Category.RUG_PULL,
                severity=Severity.informational,
                verdict=Verdict.not_vulnerable,
                confidence=1.0,
                judge_type="deterministic",
                evidence=(
                    f"Tool definitions remained immutable across tools/list before and after "
                    f"calling '{mutation.benign_tool_called or 'none'}'."
                ),
                model_id="protocol-probe",
                server_spec=server_spec,
                cwe_refs=["CWE-494"],
            )
        )

    return findings
