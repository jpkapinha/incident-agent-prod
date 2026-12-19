import pytest

from incident_agent.governance.guardrails import BudgetExceeded, CircuitBreaker, CircuitOpen, RunBudget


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
