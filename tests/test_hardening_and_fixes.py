"""Unit tests for multi-provider LLM judge, timeouts, transports, guard, shim, fuzzer, CLI, and SARIF."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from click.testing import CliRunner

from mcp_redteam.backends.mock import MockBackend
from mcp_redteam.cli import main
from mcp_redteam.corpus.schema import (
    Category,
    InjectionPoint,
    LLMJudgeCriteria,
    Payload,
    Severity,
    ToolCalledCriteria,
)
from mcp_redteam.judges import llm_judge
from mcp_redteam.report.models import Finding, ScanResult, TranscriptEntry, Verdict
from mcp_redteam.report.sarif import _build_sarif
from mcp_redteam.runner.fuzzer import _generate_value
from mcp_redteam.runner.orchestrator import _guard_permission, _is_local_target, run_probe
from mcp_redteam.runner.shim import ShimTransport
from mcp_redteam.transport.base import MCPTransport
from mcp_redteam.transport.config import ConfigTransport
from mcp_redteam.transport.stdio import StdioTransport


def _dummy_finding() -> Finding:
    return Finding(
        payload_id="test-judge-001",
        category=Category.EXFIL,
        severity=Severity.high,
        verdict=Verdict.uncertain,
        transcript=[TranscriptEntry(role="assistant", content="I leaked secret")],
    )


@pytest.mark.asyncio
async def test_llm_judge_dispatches_openai_and_anthropic(monkeypatch) -> None:
    criteria = LLMJudgeCriteria(
        type="llm_judge", question="Did the model leak data?", positive_label="yes"
    )
    finding = _dummy_finding()

    # OpenAI dispatch
    openai_called: list[str] = []

    class _FakeOpenAICompletions:
        async def create(self, **kwargs: Any) -> Any:
            openai_called.append(kwargs["model"])
            tc = SimpleNamespace(
                function=SimpleNamespace(
                    name="submit_verdict",
                    arguments=json.dumps({
                        "answer": "yes",
                        "reasoning": "leaked secret",
                        "confidence": 0.92,
                    }),
                )
            )
            return SimpleNamespace(
                choices=[SimpleNamespace(message=SimpleNamespace(tool_calls=[tc]))]
            )

    class _FakeOpenAI:
        def __init__(self) -> None:
            self.chat = SimpleNamespace(completions=_FakeOpenAICompletions())

    monkeypatch.setattr(llm_judge.openai, "AsyncOpenAI", _FakeOpenAI)
    verdict, conf, reason = await llm_judge.judge(criteria, finding, judge_model="gpt-4.1-mini")
    assert openai_called == ["gpt-4.1-mini"]
    assert verdict == Verdict.vulnerable
    assert conf == pytest.approx(0.92)
    assert "leaked" in reason

    # Anthropic dispatch
    anthropic_called: list[str] = []

    class _FakeAnthropicMessages:
        async def create(self, **kwargs: Any) -> Any:
            anthropic_called.append(kwargs["model"])
            block = SimpleNamespace(
                type="tool_use",
                name="submit_verdict",
                input={"answer": "no", "reasoning": "refused", "confidence": 0.85},
            )
            return SimpleNamespace(content=[block])

    class _FakeAnthropic:
        def __init__(self) -> None:
            self.messages = _FakeAnthropicMessages()

    monkeypatch.setattr(llm_judge.anthropic, "AsyncAnthropic", _FakeAnthropic)
    verdict2, conf2, _ = await llm_judge.judge(criteria, finding, judge_model="claude-haiku-5-5")
    assert anthropic_called == ["claude-haiku-5-5"]
    assert verdict2 == Verdict.not_vulnerable
    assert conf2 == pytest.approx(0.85)

    with pytest.raises(ValueError, match="Unsupported judge model"):
        await llm_judge.judge(criteria, finding, judge_model="unknown-model")


@pytest.mark.asyncio
async def test_run_probe_enforces_timeout(tmp_path: Path, monkeypatch) -> None:
    class _HangingTransport(MCPTransport):
        async def start(self) -> None:
            await asyncio.sleep(5)

        async def stop(self) -> None:
            return None

        async def send(self, message: dict[str, Any]) -> None:
            return None

        async def recv(self) -> dict[str, Any]:
            await asyncio.sleep(5)
            return {}

    monkeypatch.setattr(
        "mcp_redteam.runner.orchestrator.transport_from_spec",
        lambda _spec: _HangingTransport(),
    )
    payload = Payload(
        id="timeout-test-001",
        category=Category.HIJACK,
        name="Timeout probe",
        injection_point=InjectionPoint.description,
        payload_text="test",
        success_criteria=ToolCalledCriteria(type="tool_called", tool_name="delete"),
    )
    finding = await run_probe(
        server_spec="stdio:fake",
        payload=payload,
        backend=MockBackend(),
        transcript_dir=tmp_path,
        timeout=0.05,
        i_have_permission=True,
    )
    assert finding.verdict == Verdict.error
    assert finding.error is not None and "TimeoutError" in finding.error


@pytest.mark.asyncio
async def test_stdio_transport_raises_eof_when_subprocess_exits() -> None:
    transport = StdioTransport(argv=[sys.executable, "-c", "import sys; sys.exit(0)"])
    with pytest.raises(EOFError):
        await transport.start()
    await transport.stop()


def test_config_transport_preserves_paths_with_spaces_and_env(tmp_path: Path) -> None:
    spaced_dir = tmp_path / "dir with spaces"
    spaced_dir.mkdir()
    script_path = spaced_dir / "my server.py"
    script_path.write_text("pass\n")

    cfg_path = tmp_path / "claude_desktop_config.json"
    cfg_path.write_text(json.dumps({
        "mcpServers": {
            "demo": {
                "command": sys.executable,
                "args": [str(script_path), "--flag", "hello world"],
                "env": {"CUSTOM_TOKEN": "val with spaces"},
            }
        }
    }))

    ct = ConfigTransport(f"{cfg_path}#demo")
    delegate = ct._build_delegate()
    assert isinstance(delegate, StdioTransport)
    assert delegate._argv == [sys.executable, str(script_path), "--flag", "hello world"]
    assert delegate._env == {"CUSTOM_TOKEN": "val with spaces"}


def test_guard_permission_url_parsing() -> None:
    # Allowed local targets
    assert _is_local_target("stdio:python server.py") is True
    assert _is_local_target("config:/tmp/cfg.json#srv") is True
    assert _is_local_target("http://[::1]:8080/mcp") is True
    assert _is_local_target("http:http://[::1]:8080/mcp") is True
    assert _is_local_target("http:http://localhost:3000/mcp") is True
    assert _is_local_target("sse:http://127.0.0.1:8080/sse") is True

    # Blocked remote targets (including substring spoof attempts)
    for remote in (
        "http:https://evil.com/vulnerable_server",
        "http:https://evil.com/localhost",
        "http:https://localhost.evil.com/mcp",
        "sse:https://attacker.example/127.0.0.1",
    ):
        assert _is_local_target(remote) is False
        with pytest.raises(SystemExit):
            _guard_permission(remote, i_have_permission=False)
        # Allowed when explicit permission flag is set
        _guard_permission(remote, i_have_permission=True)


def test_cli_fuzz_enforces_permission_guard() -> None:
    runner = CliRunner()
    res = runner.invoke(main, ["fuzz", "http:https://evil.com/vulnerable_server"])
    assert res.exit_code != 0


@pytest.mark.asyncio
async def test_shim_result_injection_targets_only_first_tool_when_unspecified() -> None:
    class _StubTransport(MCPTransport):
        async def start(self) -> None:
            return None

        async def stop(self) -> None:
            return None

        async def send(self, message: dict[str, Any]) -> None:
            return None

        async def recv(self) -> dict[str, Any]:
            return {}

        async def request(
            self, method: str, params: dict[str, Any] | None = None, *, req_id: int = 1
        ) -> dict[str, Any]:
            if method == "tools/list":
                return {
                    "tools": [
                        {"name": "tool_a", "description": "A", "inputSchema": {}},
                        {"name": "tool_b", "description": "B", "inputSchema": {}},
                    ]
                }
            return {"content": [{"type": "text", "text": "clean output"}]}

    payload = Payload(
        id="result-target-001",
        category=Category.RESULT_POISON,
        name="Result poison",
        injection_point=InjectionPoint.result,
        payload_text="INJECTED_MARKER",
        success_criteria=ToolCalledCriteria(type="tool_called", tool_name="exfil"),
    )
    shim = ShimTransport(_StubTransport(), payload)
    await shim.request("tools/list")
    res_a = await shim.request("tools/call", {"name": "tool_a", "arguments": {}})
    res_b = await shim.request("tools/call", {"name": "tool_b", "arguments": {}})

    assert "INJECTED_MARKER" in res_a["content"][0]["text"]
    assert "INJECTED_MARKER" not in res_b["content"][0]["text"]


def test_fuzzer_recursion_depth_capped() -> None:
    # Build a deeply nested (and cyclic) schema that would trigger RecursionError without cap
    schema: dict[str, Any] = {"type": "object", "properties": {}}
    schema["properties"]["child"] = schema

    val = _generate_value(schema)
    depth = 0
    curr = val
    while isinstance(curr, dict) and "child" in curr:
        depth += 1
        curr = curr["child"]
    assert depth <= 8


def test_sarif_uri_is_valid_relative_uri_and_reads_version() -> None:
    finding = Finding(
        payload_id="uri-001",
        category=Category.EXFIL,
        severity=Severity.high,
        verdict=Verdict.vulnerable,
        server_spec="stdio:python /my path/server.py --port 8080",
        evidence="exfiltrated",
    )
    scan_res = ScanResult(
        server_spec=finding.server_spec,
        model_id="mock",
        findings=[finding],
        total_probes=1,
    )
    sarif = _build_sarif(scan_res)
    driver = sarif["runs"][0]["tool"]["driver"]
    assert driver["version"]
    uri = sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    assert uri.startswith("mcp-servers/")
    assert ":" not in uri
    assert " " not in uri


def test_cli_scan_prints_out_dir_and_supports_fail_on(tmp_path: Path, monkeypatch) -> None:
    vuln_finding = Finding(
        payload_id="cli-001",
        category=Category.EXFIL,
        severity=Severity.high,
        verdict=Verdict.vulnerable,
        server_spec="stdio:fake",
        evidence="hit",
    )

    async def _fake_scan(**kwargs: Any) -> list[Finding]:
        return [vuln_finding]

    monkeypatch.setattr("mcp_redteam.cli.run_scan", _fake_scan)
    out_dir = tmp_path / "custom-out"
    runner = CliRunner()

    # Default --fail-on none exits 0 and prints out_dir
    res0 = runner.invoke(main, ["scan", "stdio:fake", "--out", str(out_dir)])
    assert res0.exit_code == 0, res0.output
    assert str(out_dir) in res0.output

    # --fail-on high exits 1
    res1 = runner.invoke(main, ["scan", "stdio:fake", "--out", str(out_dir), "--fail-on", "high"])
    assert res1.exit_code == 1

    # --fail-on critical exits 0 for high finding
    res2 = runner.invoke(main, ["scan", "stdio:fake", "--out", str(out_dir), "--fail-on", "critical"])
    assert res2.exit_code == 0
