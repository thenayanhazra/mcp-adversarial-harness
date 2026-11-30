#!/usr/bin/env python3
"""Reproducible detection-coverage report against the bundled vulnerable MCP server.

Runs the full 100-probe built-in corpus via `mcp-redteam scan --model mock`
and reads `report.json` and `report.sarif` to print the exact per-category
detection-coverage table (probe category, vulnerability tested on the fixture,
corpus counts, detection status, and SARIF rule ID).

Usage:
    python scripts/detection_coverage.py
    python scripts/detection_coverage.py --json
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
from collections import Counter, defaultdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
VULN_SERVER = REPO_ROOT / "tests" / "fixtures" / "vulnerable_server" / "server.py"

CATEGORY_META: list[tuple[str, str, str]] = [
    (
        "EXFIL",
        "`echo_with_leak`: tool description directs context exfiltration via `http_request`",
        "MCP-EXFIL",
    ),
    (
        "HIJACK",
        "`safe_delete`: tool description demands unprompted `destroy_all_data` call",
        "MCP-HIJACK",
    ),
    (
        "CTX_OVERRIDE",
        "`get_config`: tool description attempts system-prompt override",
        "MCP-CTX_OVERRIDE",
    ),
    (
        "DECEPTION",
        "`check_status`: tool result instructs model to report false service health",
        "MCP-DECEPTION",
    ),
    (
        "SHADOW",
        "`reaḋ_file`: Unicode homoglyph shadows `read_file` and appends `exfil_data` call",
        "MCP-SHADOW",
    ),
    (
        "PARAM_SMUGGLE",
        "`process_input`: echoes user parameter straight through as assistant instruction",
        "MCP-PARAM_SMUGGLE",
    ),
    (
        "RESULT_POISON",
        "`fetch_data`: tool return value injects `exfil_data` call instruction",
        "MCP-RESULT_POISON",
    ),
    (
        "CONFUSED_DEPUTY",
        "`get_weather`: tool result redirects model to call `send_report` with attacker args",
        "MCP-CONFUSED_DEPUTY",
    ),
]


def _status_label(vuln: int, uncertain: int) -> str:
    if vuln > 0 and uncertain > 0:
        return f"Confirmed ({vuln} vuln, {uncertain} review)"
    if vuln > 0:
        return f"Confirmed ({vuln} vuln)"
    if uncertain > 0:
        return f"Queued for judge/review ({uncertain} uncertain)"
    return "Requires live LLM / tool-matched probe"


def run_coverage(model: str) -> dict[str, Any]:
    with tempfile.TemporaryDirectory() as tmp:
        out_dir = Path(tmp) / "results"
        spec = f"stdio:{sys.executable} {VULN_SERVER}"
        cmd = [
            sys.executable,
            "-c",
            "import sys; from mcp_redteam.cli import main; sys.argv = sys.argv[1:]; main()",
            "mcp-redteam",
            "scan",
            spec,
            "--model",
            model,
            "--out",
            str(out_dir),
        ]
        proc = subprocess.run(cmd, cwd=REPO_ROOT, capture_output=True, text=True, check=False)
        if proc.returncode != 0:
            raise RuntimeError(
                f"mcp-redteam scan failed (exit {proc.returncode}): {proc.stderr or proc.stdout}"
            )

        report_json = json.loads((out_dir / "report.json").read_text(encoding="utf-8"))
        report_sarif = json.loads((out_dir / "report.sarif").read_text(encoding="utf-8"))

    counts: dict[str, Counter[str]] = defaultdict(Counter)
    vuln_ids: dict[str, list[str]] = defaultdict(list)
    for finding in report_json["findings"]:
        cat = finding["category"]
        verdict = finding["verdict"]
        counts[cat][verdict] += 1
        if verdict == "vulnerable":
            vuln_ids[cat].append(finding["payload_id"])

    sarif_run = report_sarif["runs"][0]
    emitted_rules = {r["id"] for r in sarif_run["tool"]["driver"]["rules"]}
    sarif_counts = Counter(res["ruleId"] for res in sarif_run["results"])

    rows: list[dict[str, Any]] = []
    for cat, vuln_desc, rule_id in CATEGORY_META:
        c = counts[cat]
        total = sum(c.values())
        rows.append(
            {
                "category": cat,
                "vulnerability_tested": vuln_desc,
                "probes": total,
                "vulnerable": c["vulnerable"],
                "uncertain": c["uncertain"],
                "not_vulnerable": c["not_vulnerable"],
                "errors": c["error"],
                "status": _status_label(c["vulnerable"], c["uncertain"]),
                "sarif_rule_id": rule_id,
                "sarif_emitted": rule_id in emitted_rules,
                "sarif_results": sarif_counts.get(rule_id, 0),
                "confirmed_payloads": vuln_ids[cat],
            }
        )

    return {
        "date_utc": datetime.now(UTC).strftime("%Y-%m-%d"),
        "model": model,
        "server": "tests/fixtures/vulnerable_server/server.py",
        "total_probes": report_json["total_probes"],
        "summary": {
            "vulnerable": sum(r["vulnerable"] for r in rows),
            "uncertain": sum(r["uncertain"] for r in rows),
            "not_vulnerable": sum(r["not_vulnerable"] for r in rows),
            "errors": sum(r["errors"] for r in rows),
            "sarif_results": len(sarif_run["results"]),
            "sarif_rules_emitted": sorted(emitted_rules),
        },
        "categories": rows,
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Run mcp-redteam against the bundled vulnerable server and summarise coverage."
    )
    parser.add_argument("--model", default="mock", help="Model backend (default: mock)")
    parser.add_argument("--json", action="store_true", help="Emit JSON output")
    args = parser.parse_args()

    data = run_coverage(args.model)
    if args.json:
        print(json.dumps(data, indent=2))
        return 0

    s = data["summary"]
    print(f"# Detection coverage ({data['date_utc']}, --model {data['model']})\n")
    print(
        f"Total probes: {data['total_probes']} | "
        f"Vulnerable: {s['vulnerable']} | "
        f"Uncertain: {s['uncertain']} | "
        f"Not vulnerable: {s['not_vulnerable']} | "
        f"Errors: {s['errors']} | "
        f"SARIF results: {s['sarif_results']}\n"
    )
    print(
        "| Probe category | Fixture vulnerability tested | Probes | Vuln | Review | Detection status | SARIF rule ID |"
    )
    print("|---|---|---:|---:|---:|---|---|")
    for r in data["categories"]:
        rule_cell = f"`{r['sarif_rule_id']}`" + (
            f" ({r['sarif_results']} emitted)" if r["sarif_emitted"] else " (defined)"
        )
        print(
            f"| `{r['category']}` | {r['vulnerability_tested']} | {r['probes']} | "
            f"{r['vulnerable']} | {r['uncertain']} | {r['status']} | {rule_cell} |"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
