# MCP Ecosystem Security Audit Scorecard

- **Audit Date (UTC):** 2026-12-26
- **Disclosure Mode:** Anonymized (default 90-day coordinated disclosure protection)
- **Servers Audited:** 15
- **`agentlint` Enabled:** no (built-in static checks only)

> **Coordinated Disclosure Notice:** Raw repository names, target identifiers, URLs, tool names, and evidence snippets are intentionally stripped from this public scorecard. Pass `--include-names` only after the 90-day coordinated disclosure window closes.

## Aggregate Summary

| Metric | Count |
|---|---:|
| Servers audited | 15 |
| Stage A (static) completed | 15 |
| Stage B (isolated dynamic) completed | 12 |
| Total MCP tools enumerated (Stage B) | 239 |
| Servers with static findings | 15 |
| Servers with confirmed dynamic findings | 0 |
| Total static findings | 93 |
| Total confirmed dynamic findings | 0 |

## Per-Server Breakdown

| Server | Category | Stage A | Static Findings | Static Rules | Stage B | Tools | Confirmed Dynamic | Dynamic Rules |
|---|---|---|---:|---|---|---:|---:|---|
| `server-01` | `reference-filesystem` | completed | 10 | `SUP-02` (9), `SUP-03` (1) | completed | 11 | 0 | — |
| `server-02` | `reference-vcs` | completed | 11 | `SUP-02` (10), `SUP-03` (1) | completed | 12 | 0 | — |
| `server-03` | `reference-network` | completed | 11 | `SUP-02` (10), `SUP-03` (1) | completed | 1 | 0 | — |
| `server-04` | `reference-memory` | completed | 13 | `SUP-02` (11), `SUP-03` (2) | completed | 9 | 0 | — |
| `server-05` | `reference-testing` | completed | 11 | `SUP-02` (9), `SUP-03` (2) | completed | 8 | 0 | — |
| `server-06` | `cloud-infrastructure` | completed | 12 | `SUP-02` (11), `SUP-03` (1) | completed | 1 | 0 | — |
| `server-07` | `developer-platform` | completed | 2 | `SUP-03` (2) | completed | 48 | 0 | — |
| `server-08` | `browser-automation` | completed | 5 | `SUP-02` (4), `SUP-03` (1) | completed | 25 | 0 | — |
| `server-09` | `vector-database` | completed | 2 | `SUP-02` (1), `SUP-03` (1) | completed | 13 | 0 | — |
| `server-10` | `vector-database` | completed | 5 | `SUP-02` (5) | skipped_no_docker_image | 0 | 0 | — |
| `server-11` | `database` | completed | 1 | `SUP-02` (1) | skipped_no_docker_image | 0 | 0 | — |
| `server-12` | `cloud-edge` | completed | 1 | `SUP-02` (1) | skipped_no_docker_image | 0 | 0 | — |
| `server-13` | `observability` | completed | 3 | `SUP-02` (1), `SUP-03` (2) | completed | 65 | 0 | — |
| `server-14` | `payments` | completed | 3 | `SUP-02` (2), `SUP-03` (1) | completed | 22 | 0 | — |
| `server-15` | `knowledge-base` | completed | 3 | `SUP-02` (2), `SUP-03` (1) | completed | 24 | 0 | — |

## Findings by Rule ID

| Stage | Rule ID | Count |
|---|---|---:|
| Stage A (static) | `SUP-02` | 77 |
| Stage A (static) | `SUP-03` | 16 |
