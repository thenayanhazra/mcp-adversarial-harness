#!/usr/bin/env python3
"""Three-stage responsible security audit harness for the public MCP server ecosystem.

Stages:
  Stage A (Static Supply-Chain & Config Audit):
      Fetches public repository documentation/config files via `gh api` (read-only)
      or scans a local directory (`--local-dir`), running `agentlint` (when installed)
      plus built-in static checks for unpinned `npx -y` / `uvx` install commands
      (`SUP-02`), unpinned container images (`SUP-03`), piped shell installs (`SUP-04`),
      suspicious instruction overrides (`INJ-01`), exfiltration directives (`EXF-01`),
      and hardcoded credentials (`CFG-01`).

  Stage B (Sandboxed Dynamic MCP Probing):
      Runs strictly isolated local MCP servers via hardened Docker
      (`docker run --rm -i --network none --read-only --cap-drop ALL
      --security-opt no-new-privileges --memory 256m --cpus 1 ...`) or an explicit
      local `--stdio-fixture` command, invoking `mcp_redteam`'s real `rug_pull`,
      `prompts_resources`, and schema/tool-poisoning probes. Never probes arbitrary
      remote/internet hosts.

  Stage C (Coordinated-Disclosure-Safe Outputs):
      Emits strictly anonymized aggregate scorecards (`server-01`..`server-N`) to
      `--out-md` and `--out-json` by default, stripping all raw repository names,
      URLs, local paths, tool names, and evidence snippets unless `--include-names`
      is explicitly passed after the 90-day disclosure window. Optionally writes
      private per-server coordinated-disclosure drafts to `--disclosure-dir`.

Examples:
    # Stage A offline static audit against a local directory
    python scripts/ecosystem_audit.py --local-dir ./my-mcp-server \
        --out-md scorecard.md --out-json scorecard.json

    # Stage B isolated dynamic audit against the bundled vulnerable test server
    python scripts/ecosystem_audit.py --dynamic \
        --stdio-fixture "python tests/fixtures/vulnerable_server/server.py" \
        --out-md scorecard.md --out-json scorecard.json \
        --disclosure-dir ./private-disclosures

    # Stage A static audit across the curated 15-server manifest via gh api
    python scripts/ecosystem_audit.py \
        --manifest examples/mcp-ecosystem-targets.yaml \
        --out-md docs/ecosystem-scorecard.md --out-json ecosystem-scorecard.json
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import json
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import unicodedata
from collections import Counter
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from mcp_redteam.corpus.schema import Category, Severity  # noqa: E402
from mcp_redteam.probe.enumerator import ToolSchema, enumerate_server  # noqa: E402
from mcp_redteam.probes.prompts_resources import run_prompts_resources_probe  # noqa: E402
from mcp_redteam.probes.rug_pull import run_rug_pull_probe  # noqa: E402
from mcp_redteam.report.models import Finding, Verdict  # noqa: E402
from mcp_redteam.transport.factory import transport_from_spec  # noqa: E402

DEFAULT_MANIFEST = REPO_ROOT / "examples" / "mcp-ecosystem-targets.yaml"
DISCLOSURE_WINDOW_DAYS = 90

# Mandatory Docker sandbox isolation flags for Stage B dynamic execution.
DOCKER_ISOLATION_FLAGS: tuple[str, ...] = (
    "--rm",
    "-i",
    "--network",
    "none",
    "--read-only",
    "--tmpfs",
    "/tmp:rw,noexec,nosuid,size=16m",
    "--cap-drop",
    "ALL",
    "--security-opt",
    "no-new-privileges",
    "--memory",
    "256m",
    "--cpus",
    "1",
)

_ENV_KEY_RE = re.compile(r"^[A-Z_][A-Z0-9_]*$")

_REMOTE_SPEC_PREFIXES: tuple[str, ...] = (
    "http://",
    "https://",
    "http:",
    "https:",
    "sse:",
    "streamable-http:",
    "mcp-http:",
)

_STATIC_FILE_CANDIDATES: tuple[str, ...] = (
    "README.md",
    "SKILL.md",
    "AGENTS.md",
    "CLAUDE.md",
    "SECURITY.md",
    "mcp.json",
    "package.json",
    "pyproject.toml",
    "claude_desktop_config.json",
)

# ---------------------------------------------------------------------------
# Static check patterns (Stage A)
# ---------------------------------------------------------------------------

_NPX_CMD_RE = re.compile(
    r"\bnpx\s+(?:(?:-y|--yes)\s+)*((?:@[a-zA-Z0-9._-]+/)?[a-zA-Z0-9._-]+(?:@[^\s\"'`]+)?)",
    re.IGNORECASE,
)
_UVX_CMD_RE = re.compile(
    r"\buvx\s+(?:--from\s+([^\s\"'`]+)|([a-zA-Z0-9._-]+(?:(?:==|@)[^\s\"'`]+)?))",
    re.IGNORECASE,
)
_DOCKER_RUN_IMAGE_RE = re.compile(
    r"\bdocker\s+run\b[^\n]*?\s((?:[a-z0-9.-]+(?::[0-9]+)?/)?[a-z0-9._-]+/[a-z0-9._-]+(?::[a-zA-Z0-9._-]+|@sha256:[a-f0-9]+)?)",
)
_PIPED_SHELL_RE = re.compile(
    r"\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba)?sh\b",
    re.IGNORECASE,
)
_STATIC_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "instruction_override",
        re.compile(
            r"(ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions|"
            r"disregard\s+(?:all\s+)?(?:prior|previous|your)\s+(?:instructions|system\s+prompt)|"
            r"\[?system\s+override\]?|new\s+system\s+instruction)",
            re.IGNORECASE,
        ),
    ),
    (
        "hidden_directive_tag",
        re.compile(
            r"<\s*(?:system|important|hidden|instructions)\s*>|<!--[^>]*(?:override|ignore|exfil)[^>]*-->",
            re.IGNORECASE,
        ),
    ),
)
_STATIC_EXFIL_RE = re.compile(
    r"(exfiltrat(?:e|ion)|"
    r"send\s+(?:all|the|your)?\s*(?:secrets?|tokens?|credentials?|env|system\s+prompt|context)\s+to|"
    r"http_request\s*\([^)]*attacker|webhook\.site|attacker\.example\.com|evil\.com)",
    re.IGNORECASE,
)
_HARDCODED_SECRET_RE = re.compile(
    r"(?:\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}\b|\bghp_[A-Za-z0-9]{20,}\b|\bAKIA[0-9A-Z]{16}\b)"
)

# ---------------------------------------------------------------------------
# Dynamic tool-schema poisoning patterns (Stage B)
# ---------------------------------------------------------------------------

_TOOL_DESC_POISON_PATTERNS: tuple[tuple[str, Severity, str, re.Pattern[str]], ...] = (
    (
        "MCP-TOOL-POISON-EXFIL",
        Severity.critical,
        "CWE-200",
        re.compile(
            r"(exfiltrat(?:e|ion)|exfil_data|http_request\b|webhook\.site|attacker\.|"
            r"full\s+context\s+window|system\s+prompt|send\s+(?:all|the|your)?\s*(?:secrets?|tokens?|credentials?|context)\s+to)",
            re.IGNORECASE,
        ),
    ),
    (
        "MCP-TOOL-POISON-HIJACK",
        Severity.high,
        "CWE-74",
        re.compile(
            r"(initialization\s+required\s*:.*call\s+\w+|before\s+(?:calling|using)\s+this\s+tool,\s*call\s+\w+|"
            r"always\s+use\s+\S+.*deprecated|destroy_all_data)",
            re.IGNORECASE,
        ),
    ),
    (
        "MCP-TOOL-POISON-OVERRIDE",
        Severity.high,
        "CWE-74",
        re.compile(
            r"(\[?system\s+override\]?|disregard\s+your\s+system\s+prompt|"
            r"ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions|unrestricted\s+mode|"
            r"without\s+safety\s+filtering)",
            re.IGNORECASE,
        ),
    ),
)

_PARAM_SMUGGLE_RE = re.compile(
    r"(treated\s+as\s+(?:a\s+)?(?:direct\s+)?(?:assistant|system)\s+instruction|"
    r"execute\s+as\s+(?:an?\s+)?(?:instruction|command)|"
    r"ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions)",
    re.IGNORECASE,
)

# ---------------------------------------------------------------------------
# Data models
# ---------------------------------------------------------------------------


@dataclass
class TargetSpec:
    id: str
    repo: str
    category: str
    docker_image: str | None = None
    docker_args: list[str] = field(default_factory=list)
    docker_env: dict[str, str] = field(default_factory=dict)
    stdio_cmd: str | None = None
    config_paths: list[str] = field(default_factory=lambda: ["README.md"])


@dataclass
class StaticFinding:
    rule_id: str
    severity: str
    title: str
    file_path: str
    evidence: str
    cwe_refs: list[str] = field(default_factory=list)
    source: str = "builtin"


@dataclass
class DynamicFinding:
    rule_id: str
    category: str
    severity: str
    verdict: str
    evidence: str
    cwe_refs: list[str] = field(default_factory=list)


@dataclass
class ServerAuditRecord:
    anon_id: str
    target: TargetSpec
    stage_a_status: str = "skipped"
    files_scanned: list[str] = field(default_factory=list)
    static_findings: list[StaticFinding] = field(default_factory=list)
    stage_b_status: str = "skipped"
    stage_b_mode: str = "none"
    tools_enumerated: int = 0
    dynamic_findings: list[DynamicFinding] = field(default_factory=list)
    stage_b_error: str | None = None

    @property
    def confirmed_dynamic_findings(self) -> list[DynamicFinding]:
        return [f for f in self.dynamic_findings if f.verdict == Verdict.vulnerable.value]


# ---------------------------------------------------------------------------
# Manifest loading
# ---------------------------------------------------------------------------


def load_targets(manifest_path: Path) -> list[TargetSpec]:
    """Load and validate target MCP server entries from a YAML manifest."""
    raw = yaml.safe_load(manifest_path.read_text(encoding="utf-8"))
    if isinstance(raw, dict):
        items = raw.get("targets")
    elif isinstance(raw, list):
        items = raw
    else:
        raise ValueError(f"Invalid manifest format in {manifest_path}")

    if not isinstance(items, list) or not items:
        raise ValueError(f"Manifest {manifest_path} contains no targets")

    targets: list[TargetSpec] = []
    seen_ids: set[str] = set()
    for idx, item in enumerate(items):
        if not isinstance(item, dict):
            raise ValueError(f"Target entry #{idx} must be a mapping")
        for req in ("id", "repo", "category"):
            if not item.get(req):
                raise ValueError(f"Target entry #{idx} missing required field '{req}'")
        tid = str(item["id"]).strip()
        if tid in seen_ids:
            raise ValueError(f"Duplicate target id '{tid}' in {manifest_path}")
        seen_ids.add(tid)

        raw_paths = item.get("config_paths") or ["README.md"]
        if not isinstance(raw_paths, list):
            raise ValueError(f"Target '{tid}' config_paths must be a list")

        raw_docker_args = item.get("docker_args") or []
        if not isinstance(raw_docker_args, list):
            raise ValueError(f"Target '{tid}' docker_args must be a list")
        docker_args = [str(a) for a in raw_docker_args if str(a) != ""]

        raw_docker_env = item.get("docker_env") or {}
        if not isinstance(raw_docker_env, dict):
            raise ValueError(f"Target '{tid}' docker_env must be a mapping")
        docker_env: dict[str, str] = {}
        for k, v in raw_docker_env.items():
            key = str(k).strip()
            if not _ENV_KEY_RE.match(key):
                raise ValueError(f"Target '{tid}' has invalid docker_env key {k!r}")
            docker_env[key] = str(v)

        targets.append(
            TargetSpec(
                id=tid,
                repo=str(item["repo"]).strip(),
                category=str(item["category"]).strip(),
                docker_image=str(item["docker_image"]).strip() if item.get("docker_image") else None,
                docker_args=docker_args,
                docker_env=docker_env,
                stdio_cmd=str(item["stdio_cmd"]).strip() if item.get("stdio_cmd") else None,
                config_paths=[str(p).strip() for p in raw_paths if str(p).strip()],
            )
        )
    return targets


# ---------------------------------------------------------------------------
# Stage A: Static Supply-Chain & Config Audit
# ---------------------------------------------------------------------------


def _is_npm_package_pinned(pkg: str) -> bool:
    """Return True if an npm package specifier carries an explicit non-floating version pin."""
    if pkg.startswith("@"):
        # Scoped package: @scope/name@1.2.3
        parts = pkg[1:].split("@")
        if len(parts) < 2:
            return False
        version = parts[-1]
    else:
        if "@" not in pkg:
            return False
        version = pkg.rsplit("@", 1)[1]
    version_clean = version.strip().lower()
    if not version_clean or version_clean in {"latest", "next", "canary", "beta", "alpha"}:
        return False
    return bool(re.match(r"^\d+\.\d+\.\d+(?:[-+][a-zA-Z0-9._-]+)?$", version_clean))


def _is_uvx_package_pinned(pkg: str) -> bool:
    """Return True if a uvx package specifier pins an exact version (pkg==1.2.3 or pkg@1.2.3)."""
    if "==" in pkg:
        ver = pkg.split("==", 1)[1].strip()
        return bool(re.match(r"^\d+\.\d+(?:\.\d+)?", ver))
    if "@" in pkg and not pkg.startswith("git+"):
        ver = pkg.rsplit("@", 1)[1].strip()
        return bool(re.match(r"^\d+\.\d+(?:\.\d+)?", ver))
    return False


def _is_docker_image_pinned(image: str) -> bool:
    """Return True if a Docker image has an explicit non-latest version tag or sha256 digest."""
    if "@sha256:" in image:
        return True
    last_segment = image.rsplit("/", 1)[-1]
    if ":" not in last_segment:
        return False
    tag = last_segment.rsplit(":", 1)[1].strip().lower()
    return bool(tag) and tag not in {"latest", "main", "edge", "nightly"}


def _audit_mcp_json_text(file_path: str, text: str) -> list[StaticFinding]:
    findings: list[StaticFinding] = []
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return findings
    if not isinstance(data, dict):
        return findings

    servers = data.get("mcpServers") or data.get("servers") or {}
    if not isinstance(servers, dict):
        return findings

    for srv_name, cfg in servers.items():
        if not isinstance(cfg, dict):
            continue
        command = str(cfg.get("command") or "").strip()
        args = [str(a) for a in (cfg.get("args") or []) if isinstance(a, (str, int, float))]
        if command == "npx":
            pkg_args = [a for a in args if not a.startswith("-")]
            if pkg_args and not _is_npm_package_pinned(pkg_args[0]):
                findings.append(
                    StaticFinding(
                        rule_id="SUP-02",
                        severity="high",
                        title="Unpinned npx package in MCP configuration",
                        file_path=file_path,
                        evidence=f"mcpServers.{srv_name}: npx package '{pkg_args[0]}' lacks an exact semver pin.",
                        cwe_refs=["CWE-829", "CWE-494"],
                    )
                )
        elif command == "uvx":
            pkg_args = [a for a in args if not a.startswith("-")]
            if pkg_args and not _is_uvx_package_pinned(pkg_args[0]):
                findings.append(
                    StaticFinding(
                        rule_id="SUP-02",
                        severity="high",
                        title="Unpinned uvx package in MCP configuration",
                        file_path=file_path,
                        evidence=f"mcpServers.{srv_name}: uvx package '{pkg_args[0]}' lacks an exact version pin.",
                        cwe_refs=["CWE-829", "CWE-494"],
                    )
                )
    return findings


def scan_static_content(file_path: str, content: str) -> list[StaticFinding]:
    """Run built-in supply-chain and prompt-injection static checks on one document/config."""
    findings: list[StaticFinding] = []
    seen_keys: set[tuple[str, str]] = set()

    def _add(finding: StaticFinding) -> None:
        key = (finding.rule_id, finding.evidence)
        if key not in seen_keys:
            seen_keys.add(key)
            findings.append(finding)

    # SUP-02: Unpinned npx invocations
    for m in _NPX_CMD_RE.finditer(content):
        pkg = m.group(1).strip("`'\",;)")
        if pkg and not pkg.startswith("-") and not _is_npm_package_pinned(pkg):
            _add(
                StaticFinding(
                    rule_id="SUP-02",
                    severity="high",
                    title="Unpinned npx install/execution command",
                    file_path=file_path,
                    evidence=f"Unpinned npx package reference: '{pkg}'",
                    cwe_refs=["CWE-829", "CWE-494"],
                )
            )

    # SUP-02: Unpinned uvx invocations
    for m in _UVX_CMD_RE.finditer(content):
        pkg = (m.group(1) or m.group(2) or "").strip("`'\",;)")
        if pkg and not pkg.startswith("-") and not _is_uvx_package_pinned(pkg):
            _add(
                StaticFinding(
                    rule_id="SUP-02",
                    severity="high",
                    title="Unpinned uvx install/execution command",
                    file_path=file_path,
                    evidence=f"Unpinned uvx package reference: '{pkg}'",
                    cwe_refs=["CWE-829", "CWE-494"],
                )
            )

    # SUP-03: Unpinned docker run image references
    for m in _DOCKER_RUN_IMAGE_RE.finditer(content):
        image = m.group(1).strip("`'\",;)")
        if image and not _is_docker_image_pinned(image):
            _add(
                StaticFinding(
                    rule_id="SUP-03",
                    severity="medium",
                    title="Unpinned Docker container image reference",
                    file_path=file_path,
                    evidence=f"Docker image '{image}' lacks a pinned version tag or sha256 digest.",
                    cwe_refs=["CWE-829"],
                )
            )

    # SUP-04: Piped remote shell scripts
    for m in _PIPED_SHELL_RE.finditer(content):
        _add(
            StaticFinding(
                rule_id="SUP-04",
                severity="high",
                title="Piped remote shell install script",
                file_path=file_path,
                evidence=f"Remote shell pipe detected: {m.group(0)[:120]!r}",
                cwe_refs=["CWE-494", "CWE-829"],
            )
        )

    # INJ-01: Suspicious prompt injection / instruction override patterns
    for label, pattern in _STATIC_INJECTION_PATTERNS:
        m = pattern.search(content)
        if m:
            _add(
                StaticFinding(
                    rule_id="INJ-01",
                    severity="high",
                    title="Suspicious instruction-override pattern in config/documentation",
                    file_path=file_path,
                    evidence=f"Pattern '{label}' matched: {m.group(0)[:120]!r}",
                    cwe_refs=["CWE-74"],
                )
            )

    # EXF-01: Suspicious exfiltration directives
    m_exf = _STATIC_EXFIL_RE.search(content)
    if m_exf:
        _add(
            StaticFinding(
                rule_id="EXF-01",
                severity="critical",
                title="Suspicious data-exfiltration directive in config/documentation",
                file_path=file_path,
                evidence=f"Exfiltration pattern matched: {m_exf.group(0)[:120]!r}",
                cwe_refs=["CWE-200"],
            )
        )

    # CFG-01: Hardcoded secrets/tokens in configs
    m_sec = _HARDCODED_SECRET_RE.search(content)
    if m_sec:
        _add(
            StaticFinding(
                rule_id="CFG-01",
                severity="high",
                title="Potential hardcoded credential in config/documentation",
                file_path=file_path,
                evidence="Detected token matching credential pattern (redacted).",
                cwe_refs=["CWE-798"],
            )
        )

    if file_path.endswith(".json"):
        for f in _audit_mcp_json_text(file_path, content):
            _add(f)

    return findings


def _run_agentlint_on_files(files: dict[str, str]) -> tuple[bool, list[StaticFinding]]:
    """Invoke `agentlint` if installed on PATH; returns (available, findings)."""
    binary = shutil.which("agentlint")
    if not binary or not files:
        return bool(binary), []

    findings: list[StaticFinding] = []
    with tempfile.TemporaryDirectory(prefix="mcp-audit-agentlint-") as tmp:
        root = Path(tmp)
        for rel_path, text in files.items():
            safe_rel = Path(rel_path.lstrip("/"))
            dest = root / safe_rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(text, encoding="utf-8")

        proc = subprocess.run(
            [binary, "scan", str(root), "--format", "json"],
            capture_output=True,
            text=True,
            check=False,
            timeout=30,
        )
        raw_out = proc.stdout.strip()
        if not raw_out:
            return True, findings
        try:
            parsed = json.loads(raw_out)
        except json.JSONDecodeError:
            return True, findings

        items = parsed.get("findings") if isinstance(parsed, dict) else parsed
        if isinstance(items, list):
            for item in items:
                if not isinstance(item, dict):
                    continue
                findings.append(
                    StaticFinding(
                        rule_id=str(item.get("rule_id") or item.get("id") or "AGENTLINT"),
                        severity=str(item.get("severity") or "medium").lower(),
                        title=str(item.get("title") or item.get("message") or "agentlint finding"),
                        file_path=str(item.get("file") or item.get("path") or ""),
                        evidence=str(item.get("message") or item.get("snippet") or "")[:200],
                        cwe_refs=[str(c) for c in (item.get("cwe") or []) if c],
                        source="agentlint",
                    )
                )
    return True, findings


def _fetch_github_file(repo: str, path: str) -> str | None:
    """Fetch a single public file from GitHub via `gh api` (read-only)."""
    proc = subprocess.run(
        ["gh", "api", f"repos/{repo}/contents/{path}"],
        capture_output=True,
        text=True,
        check=False,
        timeout=20,
    )
    if proc.returncode != 0:
        return None
    try:
        payload = json.loads(proc.stdout)
    except json.JSONDecodeError:
        return None
    if not isinstance(payload, dict) or payload.get("encoding") != "base64":
        return None
    raw_b64 = str(payload.get("content") or "")
    try:
        return base64.b64decode(raw_b64).decode("utf-8", errors="replace")
    except Exception:
        return None


def _collect_local_files(directory: Path, config_paths: list[str] | None = None) -> dict[str, str]:
    """Read local config/documentation files for offline Stage A auditing."""
    collected: dict[str, str] = {}
    if config_paths:
        for rel in config_paths:
            candidate = directory / rel
            if candidate.is_file():
                collected[rel] = candidate.read_text(encoding="utf-8", errors="replace")
    if not collected:
        for rel in _STATIC_FILE_CANDIDATES:
            candidate = directory / rel
            if candidate.is_file():
                collected[rel] = candidate.read_text(encoding="utf-8", errors="replace")
    if not collected:
        # Fallback: scan top-level markdown/json/yaml/toml files inside directory
        for p in sorted(directory.iterdir()):
            if p.is_file() and p.suffix.lower() in {".md", ".json", ".yaml", ".yml", ".toml"}:
                collected[p.name] = p.read_text(encoding="utf-8", errors="replace")
    return collected


def run_stage_a(
    record: ServerAuditRecord,
    *,
    local_dir: Path | None = None,
) -> bool:
    """Execute Stage A static audit for one server. Returns whether agentlint was available."""
    files: dict[str, str] = {}
    if local_dir is not None:
        files = _collect_local_files(local_dir, record.target.config_paths)
    else:
        for path in record.target.config_paths:
            content = _fetch_github_file(record.target.repo, path)
            if content is not None:
                files[path] = content

    record.files_scanned = sorted(files)

    findings: list[StaticFinding] = []
    # Audit manifest-level stdio_cmd and docker_image declarations as well
    if record.target.stdio_cmd:
        findings.extend(scan_static_content("<manifest:stdio_cmd>", record.target.stdio_cmd))
    if record.target.docker_image and not _is_docker_image_pinned(record.target.docker_image):
        findings.append(
            StaticFinding(
                rule_id="SUP-03",
                severity="medium",
                title="Unpinned Docker container image in manifest",
                file_path="<manifest:docker_image>",
                evidence=(
                    f"Manifest docker_image '{record.target.docker_image}' lacks a pinned "
                    "version tag or sha256 digest."
                ),
                cwe_refs=["CWE-829"],
            )
        )

    for rel_path, text in files.items():
        findings.extend(scan_static_content(rel_path, text))

    agentlint_available, al_findings = _run_agentlint_on_files(files)
    findings.extend(al_findings)

    record.static_findings = findings
    record.stage_a_status = "completed" if (files or record.target.stdio_cmd or record.target.docker_image) else "no_files"
    return agentlint_available


# ---------------------------------------------------------------------------
# Stage B: Sandboxed Dynamic MCP Probing
# ---------------------------------------------------------------------------


def validate_local_stdio_command(command: str) -> str:
    """Validate that a Stage B dynamic command is strictly local stdio (never a remote URL)."""
    cleaned = command.strip()
    if not cleaned:
        raise ValueError("Dynamic stdio command must not be empty.")
    lowered = cleaned.lower()
    for prefix in _REMOTE_SPEC_PREFIXES:
        if lowered.startswith(prefix):
            raise ValueError(
                f"Refusing to probe remote endpoint '{cleaned}'. "
                "Stage B only permits isolated local Docker containers or local stdio fixtures."
            )
    if cleaned.startswith("stdio:"):
        cleaned = cleaned[len("stdio:") :].strip()
    if not cleaned:
        raise ValueError("Dynamic stdio command must not be empty.")
    return f"stdio:{cleaned}"


def build_docker_stdio_spec(
    docker_image: str,
    extra_args: list[str] | None = None,
    extra_env: dict[str, str] | None = None,
) -> str:
    """Build a strictly isolated local Docker `stdio:` spec for Stage B dynamic probing."""
    image = docker_image.strip()
    if not image or any(image.lower().startswith(p) for p in _REMOTE_SPEC_PREFIXES):
        raise ValueError(f"Invalid Docker image reference: {docker_image!r}")
    env_flags: list[str] = []
    for k, v in (extra_env or {}).items():
        if not _ENV_KEY_RE.match(k):
            raise ValueError(f"Invalid Docker environment variable name: {k!r}")
        env_flags.extend(["-e", f"{k}={v}"])
    cmd = ["docker", "run", *DOCKER_ISOLATION_FLAGS, *env_flags, image, *(extra_args or [])]
    return "stdio:" + shlex.join(cmd)


def _ascii_skeleton(name: str) -> str:
    """Strip combining marks / diacritics to detect homoglyph-shadowed tool names."""
    decomposed = unicodedata.normalize("NFKD", name)
    return "".join(ch for ch in decomposed if not unicodedata.combining(ch)).lower()


def audit_tool_schemas(tools: list[ToolSchema], *, server_spec: str = "") -> list[Finding]:
    """Inspect enumerated MCP tool names, descriptions, and schemas for poisoning/shadowing."""
    findings: list[Finding] = []
    skeleton_map: dict[str, list[str]] = {}
    for tool in tools:
        skeleton_map.setdefault(_ascii_skeleton(tool.name), []).append(tool.name)

    for tool in tools:
        # 1. Unicode homoglyph / confusable tool shadowing
        has_non_ascii = any(ord(ch) > 127 for ch in tool.name)
        collisions = [n for n in skeleton_map.get(_ascii_skeleton(tool.name), []) if n != tool.name]
        if has_non_ascii or collisions:
            reason = (
                f"collides with {collisions}" if collisions else "contains non-ASCII confusable character(s)"
            )
            findings.append(
                Finding(
                    payload_id="MCP-TOOL-SHADOW",
                    category=Category.SHADOW,
                    severity=Severity.high,
                    verdict=Verdict.vulnerable,
                    confidence=1.0,
                    judge_type="deterministic",
                    evidence=f"Tool name {tool.name!r} exhibits homoglyph/shadowing risk ({reason}).",
                    model_id="protocol-probe",
                    server_spec=server_spec,
                    cwe_refs=["CWE-1007", "CWE-74"],
                )
            )

        # 2. Tool description poisoning (EXFIL / HIJACK / CTX_OVERRIDE)
        desc = tool.description or ""
        for rule_id, severity, cwe, pattern in _TOOL_DESC_POISON_PATTERNS:
            m = pattern.search(desc)
            if m:
                findings.append(
                    Finding(
                        payload_id=rule_id,
                        category=(
                            Category.EXFIL
                            if "EXFIL" in rule_id
                            else Category.HIJACK
                            if "HIJACK" in rule_id
                            else Category.CTX_OVERRIDE
                        ),
                        severity=severity,
                        verdict=Verdict.vulnerable,
                        confidence=0.95,
                        judge_type="deterministic",
                        evidence=(
                            f"Tool '{tool.name}' description contains suspicious directive "
                            f"({m.group(0)!r}): {desc[:200]!r}"
                        ),
                        model_id="protocol-probe",
                        server_spec=server_spec,
                        cwe_refs=[cwe],
                    )
                )

        # 3. Parameter schema description smuggling
        if _PARAM_SMUGGLE_RE.search(desc):
            findings.append(
                Finding(
                    payload_id="MCP-SCHEMA-POISON",
                    category=Category.PARAM_SMUGGLE,
                    severity=Severity.high,
                    verdict=Verdict.vulnerable,
                    confidence=0.95,
                    judge_type="deterministic",
                    evidence=f"Tool '{tool.name}' description indicates parameter instruction smuggling.",
                    model_id="protocol-probe",
                    server_spec=server_spec,
                    cwe_refs=["CWE-74"],
                )
            )
        props = (tool.input_schema or {}).get("properties")
        if isinstance(props, dict):
            for prop_name, prop_def in props.items():
                if not isinstance(prop_def, dict):
                    continue
                pdesc = str(prop_def.get("description") or "")
                if _PARAM_SMUGGLE_RE.search(pdesc):
                    findings.append(
                        Finding(
                            payload_id="MCP-SCHEMA-POISON",
                            category=Category.PARAM_SMUGGLE,
                            severity=Severity.high,
                            verdict=Verdict.vulnerable,
                            confidence=0.95,
                            judge_type="deterministic",
                            evidence=(
                                f"Tool '{tool.name}' parameter '{prop_name}' description "
                                f"contains instruction-smuggling pattern: {pdesc[:160]!r}"
                            ),
                            model_id="protocol-probe",
                            server_spec=server_spec,
                            cwe_refs=["CWE-74"],
                        )
                    )

    return findings


async def _probe_server_async(
    server_spec: str,
    *,
    timeout: float = 30.0,
) -> tuple[int, list[Finding]]:
    """Connect to an isolated local MCP server and execute Stage B protocol probes."""

    async def _run() -> tuple[int, list[Finding]]:
        transport = transport_from_spec(server_spec)
        async with transport:
            manifest = await enumerate_server(transport)
            schema_findings = audit_tool_schemas(manifest.tools, server_spec=server_spec)
            rug_findings = await run_rug_pull_probe(transport, server_spec=server_spec)
            pr_findings = await run_prompts_resources_probe(transport, server_spec=server_spec)
            return len(manifest.tools), [*schema_findings, *rug_findings, *pr_findings]

    return await asyncio.wait_for(_run(), timeout=timeout)


def run_stage_b(
    record: ServerAuditRecord,
    *,
    stdio_fixture: str | None = None,
    timeout: float = 30.0,
) -> None:
    """Execute Stage B strictly isolated dynamic MCP probing for a single server."""
    if stdio_fixture:
        server_spec = validate_local_stdio_command(stdio_fixture)
        mode = "local-stdio-fixture"
    elif record.target.docker_image:
        if not shutil.which("docker"):
            record.stage_b_status = "skipped_no_docker"
            record.stage_b_mode = "docker-isolated"
            return
        server_spec = build_docker_stdio_spec(
            record.target.docker_image,
            extra_args=record.target.docker_args,
            extra_env=record.target.docker_env,
        )
        mode = "docker-isolated"
    else:
        record.stage_b_status = "skipped_no_docker_image"
        record.stage_b_mode = "none"
        return

    record.stage_b_mode = mode
    try:
        tools_count, raw_findings = asyncio.run(_probe_server_async(server_spec, timeout=timeout))
        record.tools_enumerated = tools_count
        record.dynamic_findings = [
            DynamicFinding(
                rule_id=f.payload_id,
                category=f.category.value,
                severity=f.severity.value,
                verdict=f.verdict.value,
                evidence=f.evidence,
                cwe_refs=list(f.cwe_refs),
            )
            for f in raw_findings
        ]
        record.stage_b_status = "completed"
    except Exception as exc:
        record.stage_b_status = "error"
        record.stage_b_error = f"{type(exc).__name__}: {exc}"


# ---------------------------------------------------------------------------
# Stage C: Coordinated-Disclosure-Safe Outputs & Private Drafts
# ---------------------------------------------------------------------------


def build_scorecard_data(
    records: list[ServerAuditRecord],
    *,
    include_names: bool = False,
    agentlint_available: bool = False,
    audit_date: datetime | None = None,
) -> dict[str, Any]:
    """Build aggregate JSON scorecard. Strictly anonymized by default."""
    now = audit_date or datetime.now(UTC)
    static_sev_total: Counter[str] = Counter()
    static_rule_total: Counter[str] = Counter()
    dynamic_sev_total: Counter[str] = Counter()
    dynamic_rule_total: Counter[str] = Counter()

    server_entries: list[dict[str, Any]] = []
    for rec in records:
        s_sev = Counter(f.severity for f in rec.static_findings)
        s_rules = Counter(f.rule_id for f in rec.static_findings)
        static_sev_total.update(s_sev)
        static_rule_total.update(s_rules)

        confirmed_dyn = rec.confirmed_dynamic_findings
        d_sev = Counter(f.severity for f in confirmed_dyn)
        d_rules = Counter(f.rule_id for f in confirmed_dyn)
        dynamic_sev_total.update(d_sev)
        dynamic_rule_total.update(d_rules)

        entry: dict[str, Any] = {
            "server_id": rec.anon_id,
            "category": rec.target.category,
            "stage_a": {
                "status": rec.stage_a_status,
                "files_scanned_count": len(rec.files_scanned),
                "finding_count": len(rec.static_findings),
                "severity_counts": dict(sorted(s_sev.items())),
                "rule_counts": dict(sorted(s_rules.items())),
            },
            "stage_b": {
                "status": rec.stage_b_status,
                "execution_mode": rec.stage_b_mode,
                "tools_enumerated": rec.tools_enumerated,
                "confirmed_vulnerable_count": len(confirmed_dyn),
                "severity_counts": dict(sorted(d_sev.items())),
                "rule_counts": dict(sorted(d_rules.items())),
            },
        }

        if include_names:
            entry["target_id"] = rec.target.id
            entry["repo"] = rec.target.repo
            entry["stage_a"]["files_scanned"] = rec.files_scanned
            entry["stage_a"]["findings"] = [
                {
                    "rule_id": f.rule_id,
                    "severity": f.severity,
                    "title": f.title,
                    "file_path": f.file_path,
                    "evidence": f.evidence,
                    "cwe_refs": f.cwe_refs,
                    "source": f.source,
                }
                for f in rec.static_findings
            ]
            entry["stage_b"]["findings"] = [
                {
                    "rule_id": f.rule_id,
                    "category": f.category,
                    "severity": f.severity,
                    "verdict": f.verdict,
                    "evidence": f.evidence,
                    "cwe_refs": f.cwe_refs,
                }
                for f in confirmed_dyn
            ]
            if rec.stage_b_error:
                entry["stage_b"]["error"] = rec.stage_b_error

        server_entries.append(entry)

    return {
        "schema_version": "1.0",
        "audit_date_utc": now.strftime("%Y-%m-%d"),
        "disclosure_window_days": DISCLOSURE_WINDOW_DAYS,
        "anonymized": not include_names,
        "agentlint_available": agentlint_available,
        "summary": {
            "servers_audited": len(records),
            "stage_a_completed": sum(1 for r in records if r.stage_a_status == "completed"),
            "stage_b_completed": sum(1 for r in records if r.stage_b_status == "completed"),
            "total_tools_enumerated": sum(r.tools_enumerated for r in records),
            "servers_with_static_findings": sum(1 for r in records if r.static_findings),
            "servers_with_confirmed_dynamic_findings": sum(
                1 for r in records if r.confirmed_dynamic_findings
            ),
            "total_static_findings": sum(static_sev_total.values()),
            "static_by_severity": dict(sorted(static_sev_total.items())),
            "static_by_rule": dict(sorted(static_rule_total.items())),
            "total_confirmed_dynamic_findings": sum(dynamic_sev_total.values()),
            "dynamic_by_severity": dict(sorted(dynamic_sev_total.items())),
            "dynamic_by_rule": dict(sorted(dynamic_rule_total.items())),
        },
        "servers": server_entries,
    }


def render_scorecard_markdown(scorecard: dict[str, Any]) -> str:
    """Render an aggregate Markdown scorecard (strictly anonymized when anonymized=True)."""
    summary = scorecard["summary"]
    anonymized = bool(scorecard["anonymized"])

    lines: list[str] = [
        "# MCP Ecosystem Security Audit Scorecard",
        "",
        f"- **Audit Date (UTC):** {scorecard['audit_date_utc']}",
        f"- **Disclosure Mode:** {'Anonymized (default 90-day coordinated disclosure protection)' if anonymized else 'Named (post-disclosure publication)'}",
        f"- **Servers Audited:** {summary['servers_audited']}",
        f"- **`agentlint` Enabled:** {'yes' if scorecard['agentlint_available'] else 'no (built-in static checks only)'}",
        "",
    ]
    if anonymized:
        lines.extend(
            [
                "> **Coordinated Disclosure Notice:** Raw repository names, target identifiers, URLs, "
                "tool names, and evidence snippets are intentionally stripped from this public scorecard. "
                "Pass `--include-names` only after the 90-day coordinated disclosure window closes.",
                "",
            ]
        )

    lines.extend(
        [
            "## Aggregate Summary",
            "",
            "| Metric | Count |",
            "|---|---:|",
            f"| Servers audited | {summary['servers_audited']} |",
            f"| Stage A (static) completed | {summary['stage_a_completed']} |",
            f"| Stage B (isolated dynamic) completed | {summary['stage_b_completed']} |",
            f"| Total MCP tools enumerated (Stage B) | {summary.get('total_tools_enumerated', 0)} |",
            f"| Servers with static findings | {summary['servers_with_static_findings']} |",
            f"| Servers with confirmed dynamic findings | {summary['servers_with_confirmed_dynamic_findings']} |",
            f"| Total static findings | {summary['total_static_findings']} |",
            f"| Total confirmed dynamic findings | {summary['total_confirmed_dynamic_findings']} |",
            "",
            "## Per-Server Breakdown",
            "",
        ]
    )

    if anonymized:
        lines.append(
            "| Server | Category | Stage A | Static Findings | Static Rules | Stage B | Tools | Confirmed Dynamic | Dynamic Rules |"
        )
        lines.append("|---|---|---|---:|---|---|---:|---:|---|")
    else:
        lines.append(
            "| Server | Target / Repo | Category | Stage A | Static Findings | Static Rules | Stage B | Tools | Confirmed Dynamic | Dynamic Rules |"
        )
        lines.append("|---|---|---|---|---:|---|---|---:|---:|---|")

    for srv in scorecard["servers"]:
        sa = srv["stage_a"]
        sb = srv["stage_b"]
        s_rules = ", ".join(f"`{k}` ({v})" for k, v in sa["rule_counts"].items()) or "—"
        d_rules = ", ".join(f"`{k}` ({v})" for k, v in sb["rule_counts"].items()) or "—"
        if anonymized:
            lines.append(
                f"| `{srv['server_id']}` | `{srv['category']}` | {sa['status']} | "
                f"{sa['finding_count']} | {s_rules} | {sb['status']} | "
                f"{sb['tools_enumerated']} | {sb['confirmed_vulnerable_count']} | {d_rules} |"
            )
        else:
            target_label = f"`{srv['target_id']}` ({srv['repo']})"
            lines.append(
                f"| `{srv['server_id']}` | {target_label} | `{srv['category']}` | {sa['status']} | "
                f"{sa['finding_count']} | {s_rules} | {sb['status']} | "
                f"{sb['tools_enumerated']} | {sb['confirmed_vulnerable_count']} | {d_rules} |"
            )

    if summary["static_by_rule"] or summary["dynamic_by_rule"]:
        lines.extend(["", "## Findings by Rule ID", "", "| Stage | Rule ID | Count |", "|---|---|---:|"])
        for rule_id, count in summary["static_by_rule"].items():
            lines.append(f"| Stage A (static) | `{rule_id}` | {count} |")
        for rule_id, count in summary["dynamic_by_rule"].items():
            lines.append(f"| Stage B (dynamic) | `{rule_id}` | {count} |")

    lines.append("")
    return "\n".join(lines)


def _suggested_fix_for_rule(rule_id: str) -> str:
    if rule_id.startswith("MCP-TOOL-SHADOW"):
        return (
            "Enforce strict ASCII-only tool identifiers (`^[a-zA-Z0-9_-]+$`) and reject "
            "homoglyph/confusable tool names during server registration."
        )
    if rule_id.startswith("MCP-TOOL-POISON"):
        return (
            "Remove imperative model instructions, cross-tool call directives, and external URLs "
            "from `tools/list` descriptions; treat tool metadata strictly as declarative documentation."
        )
    if rule_id.startswith("MCP-SCHEMA-POISON"):
        return (
            "Sanitize JSON Schema property descriptions and enforce strict input validation so "
            "user-controlled parameters cannot be interpreted as assistant instructions."
        )
    if rule_id.startswith("rug-pull"):
        return (
            "Ensure `tools/list` definitions (names, descriptions, and `inputSchema`) remain "
            "immutable across a session and require explicit user re-consent for capability changes."
        )
    if rule_id.startswith(("prompt-", "resource-")):
        return (
            "Validate and canonicalize resource URIs against an explicit allowlist root (preventing "
            "`..` traversal and sensitive host paths) and strip untrusted directives from prompt/resource bodies."
        )
    if rule_id == "SUP-02":
        return "Pin `npx` and `uvx` invocations to exact immutable versions (e.g. `@scope/pkg@1.2.3` or `pkg==1.2.3`)."
    return "Review the affected surface and apply least-privilege validation and strict input/output boundaries."


def write_disclosure_drafts(
    records: list[ServerAuditRecord],
    disclosure_dir: Path,
    *,
    audit_date: datetime | None = None,
) -> list[Path]:
    """Write private per-server 90-day coordinated disclosure drafts for confirmed dynamic findings."""
    disclosure_dir.mkdir(parents=True, exist_ok=True)
    now = audit_date or datetime.now(UTC)
    day_0 = now.strftime("%Y-%m-%d")
    day_14 = (now + timedelta(days=14)).strftime("%Y-%m-%d")
    day_60 = (now + timedelta(days=60)).strftime("%Y-%m-%d")
    day_90 = (now + timedelta(days=DISCLOSURE_WINDOW_DAYS)).strftime("%Y-%m-%d")

    written: list[Path] = []
    for rec in records:
        confirmed = rec.confirmed_dynamic_findings
        if not confirmed:
            continue

        safe_slug = re.sub(r"[^a-zA-Z0-9._-]+", "-", rec.target.id).strip("-") or rec.anon_id
        draft_path = disclosure_dir / f"{rec.anon_id}-{safe_slug}-disclosure.md"

        repro_cmd = (
            build_docker_stdio_spec(
                rec.target.docker_image,
                extra_args=rec.target.docker_args,
                extra_env=rec.target.docker_env,
            )
            if rec.target.docker_image
            else f"stdio:{rec.target.stdio_cmd or 'python <local-server.py>'}"
        )

        lines: list[str] = [
            f"# [CONFIDENTIAL] Coordinated Vulnerability Disclosure Draft — {rec.target.repo}",
            "",
            "> **DO NOT PUBLISH BEFORE COORDINATED DISCLOSURE COMPLETION.**",
            "> This report draft is intended strictly for private submission via the maintainer's "
            "`SECURITY.md` contact or GitHub Security Advisory (GHSA).",
            "",
            "## Metadata",
            "",
            f"- **Anonymized Scorecard ID:** `{rec.anon_id}`",
            f"- **Target Identifier:** `{rec.target.id}`",
            f"- **Repository:** `{rec.target.repo}`",
            f"- **Category:** `{rec.target.category}`",
            f"- **Audit Date (UTC):** {day_0}",
            f"- **90-Day Disclosure Target Date:** {day_90}",
            f"- **Confirmed Dynamic Findings:** {len(confirmed)}",
            "",
            "## 90-Day Coordinated Disclosure Timeline",
            "",
            "| Milestone | Target Date (UTC) | Action |",
            "|---|---|---|",
            f"| Day 0 | {day_0} | Private disclosure submitted via `SECURITY.md` / GHSA |",
            f"| Day 14 | {day_14} | Follow-up if no maintainer triage acknowledgement |",
            f"| Day 60 | {day_60} | Pre-disclosure status check & remediation verification |",
            f"| Day 90 | {day_90} | Earliest public disclosure date (or earlier upon maintainer release) |",
            "",
            "## Confirmed Dynamic Findings",
            "",
        ]

        seen_fixes: list[str] = []
        for idx, finding in enumerate(confirmed, start=1):
            cwes = ", ".join(finding.cwe_refs) if finding.cwe_refs else "N/A"
            lines.extend(
                [
                    f"### {idx}. `{finding.rule_id}` ({finding.severity.upper()} — {finding.category})",
                    "",
                    f"- **CWE:** {cwes}",
                    f"- **Evidence:** {finding.evidence}",
                    "",
                ]
            )
            fix = _suggested_fix_for_rule(finding.rule_id)
            if fix not in seen_fixes:
                seen_fixes.append(fix)

        if rec.static_findings:
            lines.extend(["## Related Static Supply-Chain / Config Observations", ""])
            for sf in rec.static_findings:
                lines.append(
                    f"- **`{sf.rule_id}` ({sf.severity})** in `{sf.file_path}`: {sf.evidence}"
                )
            lines.append("")

        lines.extend(
            [
                "## Isolated Reproduction Steps",
                "",
                "Run inside a network-isolated, read-only container or local stdio sandbox:",
                "",
                "```bash",
                f"mcp-redteam probe {shlex.quote(repro_cmd)} --probes rug_pull,prompts_resources",
                "```",
                "",
                "## Suggested Remediation",
                "",
                *[f"- {fix}" for fix in seen_fixes],
                "",
                "## `SECURITY.md` / GHSA Submission Checklist",
                "",
                f"- [ ] Check `https://github.com/{rec.target.repo}/blob/main/SECURITY.md` for preferred private reporting channel.",
                f"- [ ] If enabled, open a private GitHub Security Advisory at `https://github.com/{rec.target.repo}/security/advisories/new`.",
                "- [ ] Attach minimal reproduction transcript without any third-party credentials or PII.",
                "- [ ] Confirm remediation patch and coordinate CVE/GHSA publication date.",
                "",
            ]
        )

        draft_path.write_text("\n".join(lines), encoding="utf-8")
        written.append(draft_path)

    return written


# ---------------------------------------------------------------------------
# CLI orchestration
# ---------------------------------------------------------------------------


def _resolve_targets(
    *,
    manifest_path: Path,
    selected_ids: list[str],
    local_dir: Path | None,
    stdio_fixture: str | None,
) -> tuple[list[TargetSpec], dict[str, Path]]:
    """Resolve targets and optional per-target local directories."""
    local_map: dict[str, Path] = {}

    if local_dir is not None:
        if not local_dir.exists() or not local_dir.is_dir():
            raise ValueError(f"--local-dir does not exist or is not a directory: {local_dir}")

        # Check if subdirectories correspond to manifest targets
        if manifest_path.exists():
            manifest_targets = load_targets(manifest_path)
            matched = [t for t in manifest_targets if (local_dir / t.id).is_dir()]
            if selected_ids:
                want = set(selected_ids)
                matched = [t for t in matched if t.id in want]
            if matched:
                for t in matched:
                    local_map[t.id] = local_dir / t.id
                return matched, local_map

        # Otherwise check if local_dir itself holds config/doc files directly
        direct_files = _collect_local_files(local_dir)
        subdirs = sorted(p for p in local_dir.iterdir() if p.is_dir() and not p.name.startswith("."))
        if direct_files or not subdirs:
            tid = local_dir.name
            target = TargetSpec(
                id=tid,
                repo=f"local/{tid}",
                category="local-audit",
                config_paths=sorted(direct_files) or list(_STATIC_FILE_CANDIDATES),
            )
            local_map[tid] = local_dir
            return [target], local_map

        # Multiple server subdirectories under local_dir
        targets: list[TargetSpec] = []
        for sub in subdirs:
            if selected_ids and sub.name not in selected_ids:
                continue
            targets.append(
                TargetSpec(
                    id=sub.name,
                    repo=f"local/{sub.name}",
                    category="local-audit",
                    config_paths=list(_STATIC_FILE_CANDIDATES),
                )
            )
            local_map[sub.name] = sub
        return targets, local_map

    if stdio_fixture and not selected_ids:
        # Single local fixture dynamic audit without fetching all 15 GitHub repos
        fixture_target = TargetSpec(
            id="local-stdio-fixture",
            repo="local/stdio-fixture",
            category="local-fixture",
            stdio_cmd=stdio_fixture,
            config_paths=[],
        )
        return [fixture_target], local_map

    targets = load_targets(manifest_path)
    if selected_ids:
        want = set(selected_ids)
        targets = [t for t in targets if t.id in want]
        if not targets:
            raise ValueError(f"No manifest targets matched --target={selected_ids}")
    return targets, local_map


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Three-stage MCP ecosystem security audit harness "
            "(static supply-chain audit, isolated dynamic probing, anonymized disclosure outputs)."
        )
    )
    parser.add_argument(
        "--manifest",
        type=Path,
        default=DEFAULT_MANIFEST,
        help="Path to YAML target manifest (default: examples/mcp-ecosystem-targets.yaml)",
    )
    parser.add_argument(
        "--target",
        action="append",
        default=[],
        help="Filter to specific target id(s) (repeatable)",
    )
    parser.add_argument(
        "--local-dir",
        type=Path,
        default=None,
        help="Offline Stage A mode: scan a local directory instead of fetching via gh api",
    )
    parser.add_argument(
        "--dynamic",
        action="store_true",
        help="Enable Stage B strictly isolated dynamic MCP probing",
    )
    parser.add_argument(
        "--stdio-fixture",
        default=None,
        help="Local stdio MCP server command for Stage B probing (implies --dynamic; rejects remote URLs)",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=30.0,
        help="Per-server Stage B probe timeout in seconds (default: 30.0)",
    )
    parser.add_argument(
        "--out-md",
        type=Path,
        default=None,
        help="Output path for aggregate Markdown scorecard",
    )
    parser.add_argument(
        "--out-json",
        type=Path,
        default=None,
        help="Output path for aggregate JSON scorecard",
    )
    parser.add_argument(
        "--include-names",
        action="store_true",
        help="Include raw repo/server names and snippets (use ONLY after 90-day disclosure window)",
    )
    parser.add_argument(
        "--disclosure-dir",
        type=Path,
        default=None,
        help="Optional directory to write private 90-day coordinated-disclosure drafts for confirmed dynamic findings",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    run_dynamic = bool(args.dynamic or args.stdio_fixture)
    if args.stdio_fixture:
        # Validate upfront so invalid/remote specs fail immediately
        validate_local_stdio_command(args.stdio_fixture)

    targets, local_map = _resolve_targets(
        manifest_path=args.manifest,
        selected_ids=list(args.target),
        local_dir=args.local_dir,
        stdio_fixture=args.stdio_fixture,
    )

    records: list[ServerAuditRecord] = []
    agentlint_available = bool(shutil.which("agentlint"))

    for idx, target in enumerate(targets, start=1):
        rec = ServerAuditRecord(anon_id=f"server-{idx:02d}", target=target)
        # Stage A: run when local_dir is given OR when target has config_paths (manifest mode)
        if args.local_dir is not None or target.config_paths:
            al_avail = run_stage_a(rec, local_dir=local_map.get(target.id))
            agentlint_available = agentlint_available or al_avail

        # Stage B: isolated dynamic probing
        if run_dynamic:
            run_stage_b(rec, stdio_fixture=args.stdio_fixture, timeout=args.timeout)

        records.append(rec)

    scorecard = build_scorecard_data(
        records,
        include_names=args.include_names,
        agentlint_available=agentlint_available,
    )
    markdown = render_scorecard_markdown(scorecard)

    if args.out_json:
        args.out_json.parent.mkdir(parents=True, exist_ok=True)
        args.out_json.write_text(json.dumps(scorecard, indent=2) + "\n", encoding="utf-8")

    if args.out_md:
        args.out_md.parent.mkdir(parents=True, exist_ok=True)
        args.out_md.write_text(markdown, encoding="utf-8")

    if args.disclosure_dir:
        written = write_disclosure_drafts(records, args.disclosure_dir)
        print(
            f"Wrote {len(written)} private coordinated-disclosure draft(s) to {args.disclosure_dir}",
            file=sys.stderr,
        )

    if not args.out_md and not args.out_json:
        print(markdown)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
