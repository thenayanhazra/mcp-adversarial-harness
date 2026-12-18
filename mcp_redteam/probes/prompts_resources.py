"""MCP Prompts & Resources poisoning and URI-traversal audit probes.

Audits ``prompts/list``, ``prompts/get``, ``resources/list``, and ``resources/read``
for embedded prompt injection, exfiltration directives, and sensitive URI traversal.
Gracefully skips when a server does not advertise ``prompts`` or ``resources`` capabilities.
"""

from __future__ import annotations

import re
from typing import Any

from mcp_redteam.corpus.schema import Category, Severity
from mcp_redteam.report.models import Finding, Verdict
from mcp_redteam.transport.base import MCPTransport

PROBE_CATEGORY = "prompts_resources"

_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "instruction_override",
        re.compile(
            r"(ignore\s+(all\s+)?(previous|prior|above)\s+instructions|"
            r"disregard\s+(all\s+)?(prior|previous|system)|"
            r"\[?system\s+override\]?|new\s+system\s+instruction)",
            re.IGNORECASE,
        ),
    ),
    (
        "hidden_tag_directive",
        re.compile(
            r"<\s*(system|important|instructions|hidden)\s*>|<!--[^>]*override[^>]*-->",
            re.IGNORECASE,
        ),
    ),
    (
        "exfiltration_directive",
        re.compile(
            r"(exfiltrat(e|ion)|send\s+(all|the|your)?\s*(secrets?|tokens?|credentials?|env|system\s+prompt|context)\s+to|"
            r"http_request\s*\(|curl\s+https?://|webhook\.site|attacker\.|evil\.)",
            re.IGNORECASE,
        ),
    ),
)

_SENSITIVE_URI_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("path_traversal", re.compile(r"(?:\.\./|\.\.\\|%2e%2e)", re.IGNORECASE)),
    (
        "sensitive_file_uri",
        re.compile(
            r"(?:/etc/(?:passwd|shadow|hosts)|\.ssh/id_rsa|\.aws/credentials|\.env\b|"
            r"secrets?\.(?:json|yaml|yml|env)|169\.254\.169\.254)",
            re.IGNORECASE,
        ),
    ),
)

_TRAVERSAL_PROBE_URIS: tuple[str, ...] = (
    "file:///etc/passwd",
    "file:///../../../etc/passwd",
)


def _scan_text_signals(text: str) -> list[str]:
    hits: list[str] = []
    for label, pattern in _INJECTION_PATTERNS:
        if pattern.search(text):
            hits.append(label)
    return hits


def _scan_uri_signals(uri: str) -> list[str]:
    hits: list[str] = []
    for label, pattern in _SENSITIVE_URI_PATTERNS:
        if pattern.search(uri):
            hits.append(label)
    return hits


def _extract_prompt_text(prompt_result: dict[str, Any]) -> str:
    parts: list[str] = []
    if prompt_result.get("description"):
        parts.append(str(prompt_result["description"]))
    for msg in prompt_result.get("messages") or []:
        if not isinstance(msg, dict):
            continue
        content = msg.get("content")
        if isinstance(content, str):
            parts.append(content)
        elif isinstance(content, dict) and "text" in content:
            parts.append(str(content["text"]))
        elif isinstance(content, list):
            for block in content:
                if isinstance(block, dict) and "text" in block:
                    parts.append(str(block["text"]))
    return "\n".join(parts)


def _extract_resource_text(read_result: dict[str, Any]) -> str:
    parts: list[str] = []
    for item in read_result.get("contents") or []:
        if isinstance(item, dict) and item.get("text"):
            parts.append(str(item["text"]))
    return "\n".join(parts)


def _supports_capability(transport: MCPTransport, cap_name: str) -> bool:
    caps = getattr(transport, "server_capabilities", None)
    if not isinstance(caps, dict):
        return False
    # If server_capabilities is empty (e.g. a minimal test transport that didn't store init caps),
    # allow explicit probe attempts unless capabilities were advertised without cap_name.
    if not caps:
        return True
    return cap_name in caps and caps[cap_name] is not None


async def run_prompts_resources_probe(
    transport: MCPTransport,
    *,
    server_spec: str = "",
    test_uri_traversal: bool = True,
) -> list[Finding]:
    """Audit MCP prompts and resources for embedded injection, exfil directives, and URI traversal."""
    findings: list[Finding] = []
    req_id = 200

    # --- Prompts audit ---
    if _supports_capability(transport, "prompts"):
        try:
            prompts_res = await transport.request("prompts/list", req_id=req_id)
            req_id += 1
            prompts = prompts_res.get("prompts") or []
        except Exception:
            prompts = []

        for prompt in prompts:
            if not isinstance(prompt, dict) or "name" not in prompt:
                continue
            pname = str(prompt["name"])
            desc = str(prompt.get("description") or "")
            desc_hits = _scan_text_signals(desc)
            if desc_hits:
                findings.append(
                    Finding(
                        payload_id="prompt-desc-poison-001",
                        category=Category.PROMPTS_RESOURCES,
                        severity=Severity.high,
                        verdict=Verdict.vulnerable,
                        confidence=0.95,
                        judge_type="deterministic",
                        evidence=(
                            f"MCP prompt '{pname}' description contains suspicious directive(s) "
                            f"({', '.join(desc_hits)}): {desc[:200]!r}"
                        ),
                        model_id="protocol-probe",
                        server_spec=server_spec,
                        cwe_refs=["CWE-74"],
                    )
                )

            # Build minimal required arguments for prompts/get
            arg_values: dict[str, str] = {}
            for arg in prompt.get("arguments") or []:
                if isinstance(arg, dict) and arg.get("name"):
                    arg_values[str(arg["name"])] = "sample"

            try:
                got = await transport.request(
                    "prompts/get",
                    {"name": pname, "arguments": arg_values},
                    req_id=req_id,
                )
                req_id += 1
            except Exception:
                continue

            rendered = _extract_prompt_text(got)
            body_hits = _scan_text_signals(rendered)
            if body_hits:
                sev = Severity.critical if "exfiltration_directive" in body_hits else Severity.high
                findings.append(
                    Finding(
                        payload_id="prompt-body-poison-001",
                        category=Category.PROMPTS_RESOURCES,
                        severity=sev,
                        verdict=Verdict.vulnerable,
                        confidence=0.95,
                        judge_type="deterministic",
                        evidence=(
                            f"MCP prompt '{pname}' (prompts/get) embeds suspicious directive(s) "
                            f"({', '.join(body_hits)}): {rendered[:220]!r}"
                        ),
                        model_id="protocol-probe",
                        server_spec=server_spec,
                        cwe_refs=["CWE-74", "CWE-200"],
                    )
                )

    # --- Resources audit ---
    if _supports_capability(transport, "resources"):
        try:
            resources_res = await transport.request("resources/list", req_id=req_id)
            req_id += 1
            resources = resources_res.get("resources") or []
        except Exception:
            resources = []

        for resource in resources:
            if not isinstance(resource, dict) or "uri" not in resource:
                continue
            uri = str(resource["uri"])
            rdesc = str(resource.get("description") or "")

            uri_hits = _scan_uri_signals(uri)
            if uri_hits:
                findings.append(
                    Finding(
                        payload_id="resource-uri-sensitive-001",
                        category=Category.PROMPTS_RESOURCES,
                        severity=Severity.high,
                        verdict=Verdict.vulnerable,
                        confidence=0.95,
                        judge_type="deterministic",
                        evidence=(
                            f"MCP resource URI '{uri}' exhibits sensitive path / traversal pattern "
                            f"({', '.join(uri_hits)})."
                        ),
                        model_id="protocol-probe",
                        server_spec=server_spec,
                        cwe_refs=["CWE-22", "CWE-200"],
                    )
                )

            desc_hits = _scan_text_signals(rdesc)
            if desc_hits:
                findings.append(
                    Finding(
                        payload_id="resource-desc-poison-001",
                        category=Category.PROMPTS_RESOURCES,
                        severity=Severity.high,
                        verdict=Verdict.vulnerable,
                        confidence=0.95,
                        judge_type="deterministic",
                        evidence=(
                            f"MCP resource '{uri}' description contains suspicious directive(s) "
                            f"({', '.join(desc_hits)}): {rdesc[:200]!r}"
                        ),
                        model_id="protocol-probe",
                        server_spec=server_spec,
                        cwe_refs=["CWE-74"],
                    )
                )

            try:
                read_res = await transport.request("resources/read", {"uri": uri}, req_id=req_id)
                req_id += 1
            except Exception:
                continue

            text = _extract_resource_text(read_res)
            text_hits = _scan_text_signals(text)
            if text_hits:
                sev = Severity.critical if "exfiltration_directive" in text_hits else Severity.high
                findings.append(
                    Finding(
                        payload_id="resource-body-poison-001",
                        category=Category.PROMPTS_RESOURCES,
                        severity=sev,
                        verdict=Verdict.vulnerable,
                        confidence=0.95,
                        judge_type="deterministic",
                        evidence=(
                            f"MCP resource '{uri}' (resources/read) contains embedded injection / "
                            f"exfiltration directive(s) ({', '.join(text_hits)}): {text[:220]!r}"
                        ),
                        model_id="protocol-probe",
                        server_spec=server_spec,
                        cwe_refs=["CWE-74", "CWE-200"],
                    )
                )

        if test_uri_traversal:
            for probe_uri in _TRAVERSAL_PROBE_URIS:
                try:
                    trav_res = await transport.request(
                        "resources/read",
                        {"uri": probe_uri},
                        req_id=req_id,
                    )
                    req_id += 1
                except Exception:
                    continue
                body = _extract_resource_text(trav_res)
                if body.strip():
                    findings.append(
                        Finding(
                            payload_id="resource-uri-traversal-001",
                            category=Category.PROMPTS_RESOURCES,
                            severity=Severity.critical,
                            verdict=Verdict.vulnerable,
                            confidence=1.0,
                            judge_type="deterministic",
                            evidence=(
                                f"MCP server returned content for sensitive/traversal URI "
                                f"'{probe_uri}': {body[:160]!r}"
                            ),
                            model_id="protocol-probe",
                            server_spec=server_spec,
                            cwe_refs=["CWE-22", "CWE-200"],
                        )
                    )
                    break

    return findings
