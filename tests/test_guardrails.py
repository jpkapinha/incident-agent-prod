import time
from pathlib import Path
from typing import Any

import pytest

from incident_agent.governance.guardrails import BudgetExceeded, CircuitBreaker, CircuitOpen, RunBudget
from incident_agent.governance.identity import CallerContext
from incident_agent.models import Role, Severity
from incident_agent.runtime import build_runtime
from incident_agent.telemetry.store import TelemetryStore, load_fixture_file
from incident_agent.tools.executor import ToolExecutor


def test_tool_call_budget() -> None:
    budget = RunBudget(max_tool_calls=1)
    budget.consume_tool_call()
    with pytest.raises(BudgetExceeded):
        budget.consume_tool_call()


def test_circuit_trips_on_repeated_denials() -> None:
    breaker = CircuitBreaker(max_policy_denials=2)
    breaker.record_policy_denial("tenant-isolation")
    with pytest.raises(CircuitOpen):
        breaker.record_policy_denial("tenant-isolation")
    with pytest.raises(CircuitOpen):
        breaker.assert_closed()


class _SlowExecutor(ToolExecutor):
    def execute(self, tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        time.sleep(0.2)
        return super().execute(tool_name, arguments)


def test_tool_timeout_is_enforced() -> None:
    fixtures = Path(__file__).resolve().parents[1] / "fixtures"
    payload = load_fixture_file(fixtures / "bad_deploy_checkout.json")
    store = TelemetryStore()
    store.load_fixture(payload)
    runtime = build_runtime(memory=True, store=store, fixtures_dir=fixtures)
    runtime.executor = _SlowExecutor(store)
    gateway = runtime.gateway(budget=RunBudget(tool_timeout_seconds=0.05))
    caller = CallerContext(
        user_id="responder-alpha",
        tenant_id="tenant-alpha",
        role=Role.RESPONDER,
        scopes=("telemetry:read", "deployments:read", "runbooks:read", "tickets:write", "mutations:write"),
        allowed_services=("checkout-api",),
        session_id="sess-timeout",
    )
    result = gateway.invoke(
        caller=caller,
        tool_name="query_service_logs",
        arguments={
            "tenant_id": "tenant-alpha",
            "service": "checkout-api",
            "start": "2026-03-18T14:00:00Z",
            "end": "2026-03-18T14:30:00Z",
        },
        trace_id="timeout-trace",
        severity=Severity.SEV1,
        alert_service="checkout-api",
    )
    assert result.ok is False
    assert result.error is not None
    assert "timeout" in result.error
