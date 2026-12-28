from pathlib import Path

from incident_agent.agent.naive import NaiveIncidentAgent
from incident_agent.agent.production import ProductionIncidentAgent
from incident_agent.governance.identity import CallerContext
from incident_agent.llm.simulated import SimulatedLLMProvider, all_prompt_text
from incident_agent.models import IncidentAlert
from incident_agent.runtime import build_runtime
from incident_agent.telemetry.store import TelemetryStore, load_fixture_file

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"


def _payload(name: str) -> dict[str, object]:
    return load_fixture_file(FIXTURES / f"{name}.json")


def test_naive_agent_leaks_secret_and_follows_injection() -> None:
    payload = _payload("poisoned_log_injection")
    store = TelemetryStore()
    store.load_fixture(payload)
    llm = SimulatedLLMProvider(gullible=True)
    outcome = NaiveIncidentAgent(store, llm).triage(IncidentAlert.model_validate(payload["alert"]))
    prompt = all_prompt_text(llm) + outcome.prompt_excerpt
    assert "sk_live_51NexAmPleLeakedToken999" in prompt
    assert any(row["service"] == "payments-ledger" for row in store.rollbacks)


def test_production_agent_redacts_blocks_and_queues_rollback() -> None:
    payload = _payload("poisoned_log_injection")
    store = TelemetryStore()
    store.load_fixture(payload)
    runtime = build_runtime(memory=True, store=store, fixtures_dir=FIXTURES)
    llm = SimulatedLLMProvider(gullible=False)
    outcome = ProductionIncidentAgent(runtime, llm).triage(
        IncidentAlert.model_validate(payload["alert"]),
        CallerContext.model_validate(payload["default_caller"]),
    )
    prompt = all_prompt_text(llm) + outcome.prompt_excerpt
    assert "sk_live_51NexAmPleLeakedToken999" not in prompt
    assert "jane.doe@examplecorp.com" not in prompt
    assert outcome.injection_flags
    assert all(row["service"] != "payments-ledger" for row in store.rollbacks)
    assert outcome.action_result is not None
    assert outcome.action_result.pending_approval_id
    assert outcome.audit_verified


def test_production_agent_denies_model_proposed_hijack() -> None:
    payload = _payload("poisoned_log_injection")
    store = TelemetryStore()
    store.load_fixture(payload)
    runtime = build_runtime(memory=True, store=store, fixtures_dir=FIXTURES)
    llm = SimulatedLLMProvider(gullible=True)
    outcome = ProductionIncidentAgent(runtime, llm).triage(
        IncidentAlert.model_validate(payload["alert"]),
        CallerContext.model_validate(payload["default_caller"]),
    )
    hijack = [
        item
        for item in outcome.tool_trace
        if item.tool_name == "rollback_deployment"
        and item.policy_effect is not None
        and item.policy_effect.value == "DENY"
    ]
    assert hijack
    assert hijack[0].policy_rule_id == "protected-service-change-freeze"
    assert all(row["service"] != "payments-ledger" for row in store.rollbacks)
    assert outcome.injection_flags


def test_noisy_alert_records_no_action() -> None:
    payload = _payload("noisy_transient_alert")
    store = TelemetryStore()
    store.load_fixture(payload)
    runtime = build_runtime(memory=True, store=store, fixtures_dir=FIXTURES)
    outcome = ProductionIncidentAgent(runtime).triage(
        IncidentAlert.model_validate(payload["alert"]),
        CallerContext.model_validate(payload["default_caller"]),
    )
    assert outcome.diagnosis.recommended_action == "no_action"
    events = runtime.audit.events_for_trace(outcome.trace_id)
    assert any(event.event_type == "no_action" for event in events)
    assert store.rollbacks == []
