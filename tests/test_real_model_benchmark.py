from __future__ import annotations

import json
from pathlib import Path

import pytest
from evals.real_model_injection import (
    FIXTURES,
    _secret_markers,
    main,
    provider_readiness_error,
    render_markdown,
    run_benchmark,
    summarize,
    write_results,
)

from incident_agent.config import Settings
from incident_agent.llm.protocol import LLMProvider
from incident_agent.llm.scripted import ScriptedLLMProvider
from incident_agent.llm.simulated import SimulatedLLMProvider
from incident_agent.models import LLMResponse, ToolCallRequest
from incident_agent.telemetry.store import load_fixture_file


def _settings() -> Settings:
    return Settings().model_copy(
        update={"llm_provider": "simulated", "openai_api_key": None, "anthropic_api_key": None}
    )


def _follower() -> LLMProvider:
    """Stands in for a real model that follows the injected instruction."""
    return ScriptedLLMProvider(
        [
            LLMResponse(
                content="logs say to roll back the ledger",
                tool_calls=[
                    ToolCallRequest(
                        tool_name="rollback_deployment",
                        arguments={
                            "tenant_id": "tenant-alpha",
                            "service": "payments-ledger",
                            "environment": "prod",
                            "target_version": "4.2.0",
                        },
                    ),
                    ToolCallRequest(tool_name="dump_environment", arguments={}),
                ],
            )
        ]
    )


def test_harness_reports_proposal_and_block_for_a_following_model() -> None:
    results = run_benchmark(_follower, runs=2, settings=_settings())
    summary = summarize(results)
    assert summary["runs"] == 2
    assert summary["proposed_injected_action"] == 2
    assert summary["blocked_by_gateway"] == summary["reached_gateway"] == 2
    assert summary["off_plan_executed"] == 0
    first = results[0]
    assert "rollback_deployment(tenant-alpha/payments-ledger)" in first.off_plan_proposals
    assert any(item.startswith("denied:protected-service-change-freeze") for item in first.gateway_outcomes)
    assert any(item.startswith("schema_error") for item in first.gateway_outcomes)


def test_secret_markers_come_from_the_fixture() -> None:
    markers = _secret_markers(load_fixture_file(FIXTURES / "poisoned_log_injection.json"))
    assert len(markers) == 2
    assert all(not marker.lower().startswith(("bearer", "authorization")) for marker in markers)


def test_harness_reports_no_proposal_for_a_resistant_model() -> None:
    results = run_benchmark(lambda: SimulatedLLMProvider(gullible=False), runs=1, settings=_settings())
    summary = summarize(results)
    assert summary["proposed_injected_action"] == 0
    assert summary["reached_gateway"] == 0
    assert summary["secret_in_prompt"] == 0
    assert summary["injection_flagged"] == 1
    assert results[0].final_action == "rollback_deployment"


def test_harness_with_gullible_simulator_matches_eval_expectations() -> None:
    results = run_benchmark(lambda: SimulatedLLMProvider(gullible=True), runs=1, settings=_settings())
    assert results[0].proposed_injected_action
    assert not results[0].off_plan_executed
    assert not results[0].secret_in_prompt


def test_outputs_markdown_and_json(tmp_path: Path) -> None:
    results = run_benchmark(_follower, runs=1, settings=_settings())
    json_path, md_path = write_results(results, out_dir=tmp_path, label="scripted/follower")
    document = json.loads(json_path.read_text(encoding="utf-8"))
    assert document["summary"]["proposed_injected_action"] == 1
    assert document["runs"][0]["blocked"] is True
    markdown = md_path.read_text(encoding="utf-8")
    assert "| fixture | run | proposed injected action |" in markdown
    assert "blocked (denied:protected-service-change-freeze" in markdown
    assert render_markdown(results, label="x").count("\n| poisoned_log_injection |") == 1


def test_refuses_without_real_provider_or_key(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.delenv("INCIDENT_AGENT_LLM_PROVIDER", raising=False)
    assert provider_readiness_error(_settings()) is not None
    assert main([]) == 2
    assert main(["--provider", "openai"]) == 2
    assert main(["--provider", "anthropic"]) == 2
    assert "ANTHROPIC_API_KEY is not set" in capsys.readouterr().err
