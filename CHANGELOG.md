# Changelog

All notable changes to `mcp-adversarial-harness` (`mcp-redteam`) are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Per-rule SARIF `helpUri` links pointing at the matching `MCP-<CATEGORY>` section in `docs/detection-coverage.md`, with a test asserting every emitted rule carries a valid `https://` help URI whose heading exists.

## [0.4.0] - 2026-12-27

### Added
- **Study 3 Stage B hardened Docker ecosystem audit** across 12 of 15 curated open-source MCP server containers (`--network none --read-only --cap-drop ALL --security-opt no-new-privileges --tmpfs /tmp:rw,noexec,nosuid,size=16m`), enumerating 239 live MCP tools with strict 90-day disclosure anonymization.
- Validated `docker_args` and `docker_env` target manifest support plus `total_tools_enumerated` aggregate reporting in `scripts/ecosystem_audit.py`.

### Changed
- Renamed the PyPI distribution in `pyproject.toml` from `mcp-redteam` (occupied on PyPI) to `mcp-adversarial-harness` while preserving the `mcp-redteam` CLI command and `mcp_redteam` Python package; added the `pypi` GitHub Environment for OIDC Trusted Publishing.

### Fixed
- Sent spec-compliant `"notifications/initialized"` in `StdioTransport` and `SSETransport` for clean tool enumeration against official MCP SDK servers.

## [0.3.0] - 2026-12-18

### Added
- Dynamic **rug-pull / tool-mutation** probe (`mcp_redteam/probes/rug_pull.py`) detecting mutated descriptions, schemas, and dynamically added tools across `tools/list` calls.
- **MCP Prompts & Resources poisoning** probe (`mcp_redteam/probes/prompts_resources.py`) auditing `prompts/*` and `resources/*` for embedded injection, exfiltration, and URI traversal.
- MCP 2025-03-26+ **Streamable HTTP** transport (`streamable-http:` / `mcp-http:`) with `Mcp-Session-Id` propagation and JSON + SSE response handling.
- Live replay mode in `mcp-redteam reproduce <transcript.jsonl> --server <spec> --i-have-permission` plus `mcp-redteam probe` command.

## [0.2.0] - 2026-12-17

### Added
- Hosted sample scan report under `docs/sample-report/` (`index.html`, `report.md`, `findings.sarif`, `results.json`) generated from a deterministic mock scan against the bundled vulnerable server, published via GitHub Pages (`.github/workflows/pages.yml`).
- Opt-in `publish-pypi` job in `.github/workflows/release.yml` gated on `vars.ENABLE_PYPI_PUBLISH == 'true'` using PyPI Trusted Publishing (`pypa/gh-action-pypi-publish`).
- Multi-provider LLM-as-judge dispatch supporting both Anthropic and OpenAI models.
- Detection coverage report (`docs/detection-coverage.md`), reproducible coverage script (`scripts/detection_coverage.py`), and terminal demo SVG.
- CLI `--fail-on` severity gating support and output directory reporting.

### Changed
- Hardened transports (`stdio`, `sse`, `http`), config command/env parsing, per-probe timeouts, permission guard URL parsing, fuzzer recursion depth cap, and SARIF relative artifact URIs.
- Updated Python dependencies and pinned GitHub Actions to commit SHAs with grouped Dependabot updates.
- Bumped package and protocol client version metadata from `0.1.0` to `0.2.0`.

## [0.1.0] - 2026-11-30

### Added
- Initial public release of `mcp-redteam` adversarial security harness for MCP servers.
- Built-in 100-probe injection corpus across 8 categories (`EXFIL`, `HIJACK`, `CTX_OVERRIDE`, `DECEPTION`, `SHADOW`, `PARAM_SMUGGLE`, `RESULT_POISON`, `CONFUSED_DEPUTY`).
- Bundled vulnerable test MCP server (`tests/fixtures/vulnerable_server/server.py`) and deterministic mock backend for offline/CI runs.
- Markdown, JSON, and SARIF 2.1.0 reporting with per-finding JSONL transcripts and `reproduce` replay command.
- Schema-driven parameter fuzzer (`mcp-redteam fuzz`) and server enumerator (`mcp-redteam list-tools`).
