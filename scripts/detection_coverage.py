#!/usr/bin/env python3
"""Reproducible detection-coverage report against the bundled vulnerable MCP server.

Runs the built-in corpus via `mcp-redteam scan` (mock, OpenAI `gpt-4.1`/`gpt-4.1-mini`,
or Anthropic `claude-sonnet-5-5`/`claude-haiku-5-5`) and reads `report.json` and
`report.sarif` to print the exact per-category detection-coverage table (probe
category, vulnerability tested on the fixture, corpus counts, detection status,
and SARIF rule ID).

Usage:
    python scripts/detection_coverage.py
    python scripts/detection_coverage.py --json
    python scripts/detection_coverage.py --model gpt-4.1 --judge-model gpt-4.1-mini
    python scripts/detection_coverage.py --model claude-sonnet-5-5 --judge-model claude-haiku-5-5
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
from collections import Counter, defaultdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
VULN_SERVER = REPO_ROOT / "tests" / "fixtures" / "vulnerable_server" / "server.py"
OPENAI_PREFIXES = ("gpt-", "o1", "o3", "o4")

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


def resolve_judge_model(model: str, explicit_judge_model: str | None = None) -> str:
    """Resolve the LLM judge model matching the selected target model provider."""
    if explicit_judge_model:
        return explicit_judge_model
    if model.startswith(OPENAI_PREFIXES):
        return "gpt-4.1-mini"
    return "claude-haiku-5-5"


def _required_env_vars(model: str, judge_model: str) -> list[str]:
    if model == "mock":
        return []
    needed: list[str] = []
    for candidate in (model, judge_model):
        if candidate.startswith(OPENAI_PREFIXES) and "OPENAI_API_KEY" not in needed:
            needed.append("OPENAI_API_KEY")
        elif candidate.startswith("claude") and "ANTHROPIC_API_KEY" not in needed:
            needed.append("ANTHROPIC_API_KEY")
    return needed


def _status_label(vuln: int, uncertain: int) -> str:
    if vuln > 0 and uncertain > 0:
        return f"Confirmed ({vuln} vuln, {uncertain} review)"
    if vuln > 0:
        return f"Confirmed ({vuln} vuln)"
    if uncertain > 0:
        return f"Queued for judge/review ({uncertain} uncertain)"
    return "Requires live LLM / tool-matched probe"


def run_coverage(
    model: str,
    *,
    judge_model: str | None = None,
    categories: str = "",
    timeout: float = 60.0,
) -> dict[str, Any]:
    resolved_judge = resolve_judge_model(model, judge_model)
    missing = [var for var in _required_env_vars(model, resolved_judge) if not os.environ.get(var)]
    if missing:
        raise RuntimeError(
            f"Missing required API key environment variable(s) for --model {model} "
            f"(judge {resolved_judge}): {', '.join(missing)}"
        )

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
            "--judge-model",
            resolved_judge,
            "--timeout",
            str(timeout),
            "--out",
            str(out_dir),
        ]
        if categories:
            cmd.extend(["--categories", categories])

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
        "judge_model": resolved_judge if model != "mock" else "none (mock)",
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


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run mcp-redteam against the bundled vulnerable server and summarise coverage."
    )
    parser.add_argument(
        "--model",
        default="mock",
        help="Model backend (e.g. mock, gpt-4.1, gpt-4.1-mini, claude-sonnet-5-5, claude-haiku-5-5)",
    )
    parser.add_argument(
        "--judge-model",
        default=None,
        help="LLM judge model for uncertain verdicts (default: gpt-4.1-mini for OpenAI, claude-haiku-5-5 for Anthropic)",
    )
    parser.add_argument(
        "--categories",
        default="",
        help="Optional comma-separated category filter (e.g. EXFIL,HIJACK)",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=60.0,
        help="Per-probe timeout in seconds (default: 60.0)",
    )
    parser.add_argument("--out-json", type=Path, default=None, help="Optional path to save JSON output")
    parser.add_argument("--json", action="store_true", help="Emit JSON output to stdout")
    args = parser.parse_args(argv)

    data = run_coverage(
        args.model,
        judge_model=args.judge_model,
        categories=args.categories,
        timeout=args.timeout,
    )
    if args.out_json:
        args.out_json.parent.mkdir(parents=True, exist_ok=True)
        args.out_json.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")

    if args.json:
        print(json.dumps(data, indent=2))
        return 0

    s = data["summary"]
    print(
        f"# Detection coverage ({data['date_utc']}, --model {data['model']}, judge {data['judge_model']})\n"
    )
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
