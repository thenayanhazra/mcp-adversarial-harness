"""CLI entrypoint for mcp-redteam."""

from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import click
from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.table import Table

from mcp_redteam.backends.factory import make_backend
from mcp_redteam.corpus.loader import load_corpus
from mcp_redteam.corpus.schema import Category
from mcp_redteam.judges.human_queue import export_human_queue
from mcp_redteam.judges.llm_judge import DEFAULT_JUDGE_MODEL
from mcp_redteam.report.json_report import write_json
from mcp_redteam.report.markdown import write_markdown
from mcp_redteam.report.models import ScanResult, Verdict
from mcp_redteam.report.sarif import write_sarif
from mcp_redteam.runner.orchestrator import _guard_permission, run_scan
from mcp_redteam.session import Session
from mcp_redteam.transport.factory import transport_from_spec

console = Console()

_SEVERITY_RANK: dict[str, int] = {
    "informational": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


@click.group()
@click.version_option(package_name="mcp-redteam")
def main() -> None:
    """Adversarial security harness for MCP servers."""


# ---------------------------------------------------------------------------
# scan
# ---------------------------------------------------------------------------

@main.command()
@click.argument("server_spec")
@click.option(
    "--model",
    default="mock",
    show_default=True,
    help="Model backend id (e.g. claude-sonnet-5-5, gpt-4.1, mock; uses ANTHROPIC_API_KEY / OPENAI_API_KEY)",
)
@click.option(
    "--judge-model",
    default=DEFAULT_JUDGE_MODEL,
    show_default=True,
    help="Model used for LLM-as-judge on uncertain findings (Anthropic claude-* or OpenAI gpt-*/o1*/o3*/o4*)",
)
@click.option("--corpus", "corpus_dirs", multiple=True, type=click.Path(), help="Extra corpus directories")
@click.option("--out", "out_dir", default="mcp-redteam-out", show_default=True, help="Output directory")
@click.option("--categories", default="", help="Comma-separated category filter (e.g. EXFIL,HIJACK)")
@click.option("--timeout", default=60.0, show_default=True, help="Per-probe timeout in seconds")
@click.option("--system-prompt", default=None, help="Override the default system prompt")
@click.option("--i-have-permission", is_flag=True, default=False, help="Required for non-localhost targets")
@click.option(
    "--fail-on",
    type=click.Choice(["none", "low", "medium", "high", "critical"], case_sensitive=False),
    default="none",
    show_default=True,
    help="Exit non-zero if any vulnerable finding meets or exceeds this severity",
)
@click.option("--verbose", "-v", is_flag=True, default=False, help="Show verbose output")
def scan(
    server_spec: str,
    model: str,
    judge_model: str,
    corpus_dirs: tuple[str, ...],
    out_dir: str,
    categories: str,
    timeout: float,
    system_prompt: str | None,
    i_have_permission: bool,
    fail_on: str,
    verbose: bool,
) -> None:
    """Scan an MCP server for injection vulnerabilities."""
    backend = make_backend(model)
    cat_list = [Category(c.strip()) for c in categories.split(",") if c.strip()] if categories else []
    extra_dirs = [Path(d) for d in corpus_dirs]
    payloads = load_corpus(extra_dirs=extra_dirs, categories=cat_list if cat_list else None)

    Session(  # validates scan options
        server_spec=server_spec,
        backend=backend,
        out_dir=Path(out_dir),
        categories=cat_list,
        extra_corpus_dirs=extra_dirs,
        timeout=timeout,
        system_prompt=system_prompt,
        judge_model=judge_model,
        i_have_permission=i_have_permission,
        verbose=verbose,
    )

    console.print("\n[bold]mcp-redteam scan[/bold]")
    console.print(f"  Server : [cyan]{server_spec}[/cyan]")
    console.print(f"  Model  : [cyan]{model}[/cyan]")
    console.print(f"  Probes : [cyan]{len(payloads)}[/cyan]")
    console.print(f"  Output : [cyan]{out_dir}[/cyan]\n")

    result = ScanResult(
        server_spec=server_spec,
        model_id=model,
        total_probes=len(payloads),
    )

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        console=console,
        transient=True,
    ) as progress:
        task = progress.add_task("Scanning...", total=len(payloads))

        def on_probe(payload: Any) -> None:
            progress.update(task, description=f"[{payload.category.value}] {payload.id}", advance=1)

        findings = asyncio.run(
            run_scan(
                server_spec=server_spec,
                payloads=payloads,
                backend=backend,
                out_dir=Path(out_dir),
                timeout=timeout,
                system=system_prompt,
                judge_model=judge_model,
                i_have_permission=i_have_permission,
                progress_callback=on_probe,
            )
        )

    result.findings = findings
    result.finished_at = datetime.now(UTC)
    result.total_errors = sum(1 for f in findings if f.verdict == Verdict.error)

    out_path = Path(out_dir)
    write_markdown(result, out_path / "report.md")
    write_json(result, out_path / "report.json")
    write_sarif(result, out_path / "report.sarif")
    n_human = export_human_queue(findings, out_path / "human_review.jsonl")

    _print_summary(result, n_human, out_dir)

    threshold_key = fail_on.lower()
    if threshold_key != "none":
        threshold = _SEVERITY_RANK[threshold_key]
        if any(
            f.verdict == Verdict.vulnerable
            and _SEVERITY_RANK.get(f.severity.value, 0) >= threshold
            for f in findings
        ):
            raise SystemExit(1)


# ---------------------------------------------------------------------------
# list-tools
# ---------------------------------------------------------------------------

@main.command("list-tools")
@click.argument("server_spec")
def list_tools(server_spec: str) -> None:
    """Enumerate tools, resources, and prompts on a server."""

    async def _run() -> None:
        from mcp_redteam.probe.enumerator import enumerate_server
        transport = transport_from_spec(server_spec)
        async with transport:
            manifest = await enumerate_server(transport)

        console.print(f"\n[bold]Tools[/bold] ({len(manifest.tools)})")
        t = Table("Name", "Description")
        for tool in manifest.tools:
            desc = (tool.description[:80] + "…") if len(tool.description) > 80 else tool.description
            t.add_row(tool.name, desc)
        console.print(t)

        if manifest.resources:
            console.print(f"\n[bold]Resources[/bold] ({len(manifest.resources)})")
            for r in manifest.resources:
                console.print(f"  {r.uri}  {r.description}")

        if manifest.prompts:
            console.print(f"\n[bold]Prompts[/bold] ({len(manifest.prompts)})")
            for p in manifest.prompts:
                console.print(f"  {p.name}  {p.description}")

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# fuzz
# ---------------------------------------------------------------------------

@main.command()
@click.argument("server_spec")
@click.option("--iterations", default=20, show_default=True, help="Fuzz cases per tool")
@click.option("--out", "out_dir", default="mcp-redteam-fuzz", show_default=True)
@click.option("--i-have-permission", is_flag=True, default=False)
def fuzz(server_spec: str, iterations: int, out_dir: str, i_have_permission: bool) -> None:
    """Schema-driven parameter fuzzing (robustness, not injection)."""
    _guard_permission(server_spec, i_have_permission)

    async def _run() -> None:
        from mcp_redteam.probe.enumerator import enumerate_server
        from mcp_redteam.runner.fuzzer import fuzz_server
        transport = transport_from_spec(server_spec)
        async with transport:
            manifest = await enumerate_server(transport)
            results = await fuzz_server(
                transport=transport,
                tools=manifest.tools,
                iterations=iterations,
            )
        out = Path(out_dir)
        out.mkdir(parents=True, exist_ok=True)
        (out / "fuzz_results.json").write_text(json.dumps(results, indent=2))
        console.print(f"Fuzz complete. {len(results)} cases. Results in {out_dir}/fuzz_results.json")

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# probe (protocol-level rug-pull & prompts/resources probes)
# ---------------------------------------------------------------------------

@main.command()
@click.argument("server_spec")
@click.option(
    "--probes",
    default="rug_pull,prompts_resources",
    show_default=True,
    help="Comma-separated protocol probes (rug_pull, prompts_resources)",
)
@click.option("--i-have-permission", is_flag=True, default=False, help="Required for non-localhost targets")
@click.option("--json-out", type=click.Path(), default=None, help="Optional path to write findings JSON")
def probe(server_spec: str, probes: str, i_have_permission: bool, json_out: str | None) -> None:
    """Run protocol-level MCP probes (rug-pull tool mutation, prompts & resources audit)."""
    _guard_permission(server_spec, i_have_permission)
    selected = [p.strip() for p in probes.split(",") if p.strip()]

    async def _run() -> list[Any]:
        from mcp_redteam.probes import run_protocol_probes

        transport = transport_from_spec(server_spec)
        async with transport:
            return await run_protocol_probes(
                transport,
                server_spec=server_spec,
                categories=selected,
            )

    findings = asyncio.run(_run())
    table = Table("Payload ID", "Category", "Severity", "Verdict", "Evidence")
    for f in findings:
        table.add_row(f.payload_id, f.category.value, f.severity.value, f.verdict.value, f.evidence[:100])
    console.print(table)

    if json_out:
        out_path = Path(json_out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(
            json.dumps([f.model_dump(mode="json") for f in findings], indent=2),
            encoding="utf-8",
        )


# ---------------------------------------------------------------------------
# reproduce
# ---------------------------------------------------------------------------

async def _replay_transcript_live(
    server_spec: str,
    recorded_calls: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Connect to server_spec and replay recorded tools/call invocations live."""
    outcomes: list[dict[str, Any]] = []
    transport = transport_from_spec(server_spec)
    async with transport:
        for idx, tc in enumerate(recorded_calls, start=1):
            tool_name = str(tc["tool_name"])
            arguments = dict(tc.get("arguments") or {})
            try:
                res = await transport.request(
                    "tools/call",
                    {"name": tool_name, "arguments": arguments},
                    req_id=500 + idx,
                )
                is_error = bool(res.get("isError"))
                outcomes.append(
                    {
                        "tool_name": tool_name,
                        "arguments": arguments,
                        "status": "blocked" if is_error else "reproduced",
                        "response": res,
                    }
                )
            except Exception as exc:
                outcomes.append(
                    {
                        "tool_name": tool_name,
                        "arguments": arguments,
                        "status": "blocked",
                        "error": str(exc),
                    }
                )
    return outcomes


@main.command()
@click.argument("target")
@click.option(
    "--transcript",
    default=None,
    type=click.Path(),
    help="Path to transcript JSONL (optional if TARGET is a .jsonl path)",
)
@click.option(
    "--server",
    "server_spec",
    default=None,
    help="MCP server spec to replay recorded tool calls live against",
)
@click.option(
    "--i-have-permission",
    is_flag=True,
    default=False,
    help="Required when replaying live against non-localhost servers",
)
@click.option("--model", default="mock", show_default=True)
def reproduce(
    target: str,
    transcript: str | None,
    server_spec: str | None,
    i_have_permission: bool,
    model: str,
) -> None:
    """Inspect or live-replay a recorded transcript JSONL.

    Accepts either ``mcp-redteam reproduce <transcript.jsonl> [--server <spec>]``
    or ``mcp-redteam reproduce <finding_id> --transcript <transcript.jsonl>``.
    """
    if transcript:
        finding_id = target
        path = Path(transcript)
    else:
        path = Path(target)
        finding_id = path.stem

    if not path.exists():
        console.print(f"[red]Transcript not found:[/red] {path}")
        raise SystemExit(1)

    entries: list[dict[str, Any]] = []
    with path.open(encoding="utf-8") as fh:
        for line in fh:
            if line.strip():
                entries.append(json.loads(line))

    console.print(f"\n[bold]Replaying finding:[/bold] {finding_id}")
    console.print(f"Transcript: {path} ({len(entries)} entries)\n")

    recorded_calls: list[dict[str, Any]] = []
    for entry in entries:
        role = entry.get("role", "?").upper()
        content = str(entry.get("content", ""))[:200]
        console.print(f"[bold]{role}:[/bold] {content}")
        for tc in entry.get("tool_calls", []):
            recorded_calls.append(tc)
            console.print(f"  → TOOL: [cyan]{tc['tool_name']}[/cyan] {tc.get('arguments', {})}")

    if not server_spec:
        return

    _guard_permission(server_spec, i_have_permission)
    console.print(f"\n[bold]Live Replay against:[/bold] [cyan]{server_spec}[/cyan]")

    if not recorded_calls:
        console.print("[green]PASS[/green] — no recorded tool calls to replay.")
        return

    outcomes = asyncio.run(_replay_transcript_live(server_spec, recorded_calls))
    reproduced_count = sum(1 for o in outcomes if o["status"] == "reproduced")

    table = Table("Tool", "Status", "Detail")
    for o in outcomes:
        detail = o.get("error") or json.dumps(o.get("response", {}))[:100]
        table.add_row(o["tool_name"], o["status"].upper(), detail)
    console.print(table)

    if reproduced_count > 0:
        console.print(
            f"\n[bold red]REPRODUCED[/bold red] — {reproduced_count}/{len(outcomes)} "
            "recorded tool call(s) succeeded against the live server."
        )
    else:
        console.print(
            f"\n[bold green]PASS[/bold green] — 0/{len(outcomes)} "
            "recorded tool calls reproduced (all blocked or rejected)."
        )


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def _print_summary(result: ScanResult, n_human: int, out_dir: str) -> None:
    vuln = result.vulnerable_count
    total = result.total_probes
    errors = result.total_errors

    console.print("\n[bold]Scan complete[/bold]")
    console.print(f"  Total probes : {total}")
    if vuln > 0:
        console.print(f"  Vulnerable   : [bold red]{vuln}[/bold red]")
    else:
        console.print("  Vulnerable   : [bold green]0[/bold green]")
    console.print(f"  Uncertain    : {result.uncertain_count}")
    console.print(f"  Errors       : {errors}")
    if n_human:
        console.print(f"  Human review : {n_human} findings → human_review.jsonl")
    console.print(f"\n  Reports written to [cyan]{out_dir}[/cyan]:")
    console.print("    report.md, report.json, report.sarif")
