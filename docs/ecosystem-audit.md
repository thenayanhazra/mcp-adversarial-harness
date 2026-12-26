# MCP Ecosystem Security Audit Methodology

`scripts/ecosystem_audit.py` provides a reproducible, three-stage harness for auditing public open-source Model Context Protocol (MCP) servers while enforcing strict container isolation and 90-day coordinated vulnerability disclosure safeguards.

Curated public target manifest: [`examples/mcp-ecosystem-targets.yaml`](../examples/mcp-ecosystem-targets.yaml) (15 well-known public open-source MCP server repositories).

> **Published baseline (December 2026 — Stage A + Stage B):** Read the anonymized 15-server empirical scorecard in [`docs/ecosystem-audit-2026-12.md`](ecosystem-audit-2026-12.md) ([machine-readable JSON](ecosystem-audit-2026-12.json)) — 15/15 static + 12/15 live Docker-isolated Stage B servers probed, 239 total MCP tools enumerated, 93 static supply-chain findings (77 `SUP-02` high, 16 `SUP-03` medium), and 0 confirmed dynamic protocol/poisoning findings.

---

## Three-Stage Methodology

### Stage A — Static Supply-Chain & Config Audit

Stage A inspects public repository documentation and configuration files (`README.md`, `SKILL.md`, `AGENTS.md`, `SECURITY.md`, `mcp.json`, `package.json`, `pyproject.toml`) without executing server code.

- **Read-only remote fetch:** Reads declared `config_paths` via `gh api` (never clones untrusted build hooks or executes package scripts).
- **Offline / CI mode (`--local-dir`):** Scans local directories with zero network calls.
- **`agentlint` integration:** Automatically invokes `agentlint scan` when installed on `PATH`, and falls back cleanly when absent.
- **Built-in static rules:**
  | Rule ID | Severity | Description | CWE |
  |---|---|---|---|
  | `SUP-02` | High | Unpinned `npx -y` / `uvx` package invocations lacking an immutable version pin | CWE-829, CWE-494 |
  | `SUP-03` | Medium | Unpinned Docker image references (missing explicit version tag or `@sha256:` digest, or `:latest`) | CWE-829 |
  | `SUP-04` | High | Piped remote shell installation (`curl ... \| sh` / `wget ... \| sh`) | CWE-494, CWE-829 |
  | `INJ-01` | High | Suspicious instruction-override or hidden directive tags in documentation/config | CWE-74 |
  | `EXF-01` | Critical | Suspicious data-exfiltration directives in documentation/config | CWE-200 |
  | `CFG-01` | High | Potential hardcoded API tokens or credentials in configuration examples | CWE-798 |

### Stage B — Sandboxed Dynamic MCP Probing

Stage B (`--dynamic`) connects to an **isolated local MCP server** over stdio JSON-RPC and invokes `mcp-redteam`'s protocol probes:

1. **Tool Schema & Poisoning Audit** (`MCP-TOOL-POISON-*`, `MCP-TOOL-SHADOW`, `MCP-SCHEMA-POISON`) — inspects `tools/list` for embedded injection/exfiltration/hijack instructions, Unicode homoglyph tool shadowing, and parameter instruction smuggling.
2. **Dynamic Rug-Pull Probe** (`rug_pull`) — compares `tools/list` snapshots before and after a benign `tools/call` to detect post-approval description/schema mutation or dynamically hidden tools.
3. **Prompts & Resources Audit** (`prompts_resources`) — audits `prompts/list`, `prompts/get`, `resources/list`, and `resources/read` for embedded directives and URI path traversal.

#### Mandatory Isolation Policy

Stage B **never** probes arbitrary remote or internet-hosted MCP endpoints (`http://`, `https://`, `sse:`, `streamable-http:` specs are rejected unconditionally). Target containers are executed strictly via local hardened Docker flags (plus optional per-target `docker_env` and `docker_args` declared in the manifest for stdio mode):

```bash
docker run --rm -i \
  --network none \
  --read-only \
  --tmpfs /tmp:rw,noexec,nosuid,size=16m \
  --cap-drop ALL \
  --security-opt no-new-privileges \
  --memory 256m \
  --cpus 1 \
  <image> [docker_args...]
```

| Flag | Security Control |
|---|---|
| `--network none` | Completely disables outbound/inbound networking; prevents data exfiltration or SSRF during probing |
| `--read-only` | Mounts the container root filesystem read-only |
| `--tmpfs /tmp:rw,noexec,nosuid,size=16m` | Provides a bounded, non-executable, ephemeral scratch `/tmp` for servers that require a local path or temp state |
| `--cap-drop ALL` | Drops all Linux kernel capabilities |
| `--security-opt no-new-privileges` | Blocks privilege escalation via setuid/setgid binaries |
| `--memory 256m --cpus 1` | Caps CPU and RAM against resource-exhaustion / runaway server loops |
| `--rm -i` | Ephemeral stdio-only container removed immediately on exit |

For offline unit testing and local development against your own server fixtures, pass `--stdio-fixture "<local-cmd>"` (for example, `python tests/fixtures/vulnerable_server/server.py`).

### Stage C — Coordinated-Disclosure-Safe Outputs

Public scorecards are **strictly anonymized by default**:

- Targets are mapped to opaque identifiers (`server-01` .. `server-N`).
- All raw repository names, target IDs, GitHub URLs, local paths, tool names, and evidence snippets are stripped from `--out-md` and `--out-json`.
- `--include-names` is explicitly opt-in and reserved **only** for post-disclosure publication after the 90-day window closes or maintainers publish fixes.
- `--disclosure-dir <dir>` writes private, per-server coordinated-disclosure report drafts (marked confidential) for confirmed dynamic findings.

---

## 90-Day Responsible Disclosure Policy

Any confirmed vulnerability discovered in a third-party open-source MCP server MUST follow coordinated vulnerability disclosure (aligned with CERT/CC and GitHub Security Advisory norms):

| Milestone | Timeline | Action |
|---|---|---|
| **Day 0** | Discovery / Verification | Submit private report via the repository's `SECURITY.md` contact or private GitHub Security Advisory (GHSA) |
| **Day 14** | Initial Triage | Follow up privately if no acknowledgement has been received |
| **Day 60** | Pre-Disclosure Check | Confirm remediation timeline and verify patch candidates |
| **Day 90** | Public Disclosure | Earliest date for de-anonymized publication (`--include-names`), or earlier upon coordinated maintainer advisory release |

Never commit private `--disclosure-dir` drafts to a public repository.

---

## Usage Examples

```bash
# 1. Stage A static audit across the 15 curated public MCP servers (anonymized output)
python scripts/ecosystem_audit.py \
  --manifest examples/mcp-ecosystem-targets.yaml \
  --out-md ecosystem-scorecard.md \
  --out-json ecosystem-scorecard.json

# 2. Offline Stage A static audit on a local directory
python scripts/ecosystem_audit.py \
  --local-dir ./path/to/my-mcp-server \
  --out-md local-scorecard.md \
  --out-json local-scorecard.json

# 3. Stage B isolated dynamic audit against the bundled vulnerable test fixture
python scripts/ecosystem_audit.py \
  --dynamic \
  --stdio-fixture "python tests/fixtures/vulnerable_server/server.py" \
  --out-md fixture-scorecard.md \
  --out-json fixture-scorecard.json \
  --disclosure-dir ./private-disclosures
```
