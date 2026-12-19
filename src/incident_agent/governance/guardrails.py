"""Per-run budgets, timeouts, and circuit breakers."""

from __future__ import annotations

from dataclasses import dataclass, field


class BudgetExceeded(RuntimeError):
    """Raised when a run exceeds a configured budget."""


class CircuitOpen(RuntimeError):
    """Raised when the circuit breaker has tripped."""


@dataclass
class RunBudget:
    max_tool_calls: int = 12
    max_tokens: int = 16_000
    max_cost_usd: float = 1.0
    tool_timeout_seconds: float = 5.0
    tool_calls: int = 0
    tokens: int = 0
    cost_usd: float = 0.0

    def consume_tool_call(self) -> None:
        if self.tool_calls >= self.max_tool_calls:
            raise BudgetExceeded(f"max_tool_calls exceeded ({self.tool_calls}/{self.max_tool_calls})")
        self.tool_calls += 1

    def consume_tokens(self, input_tokens: int, output_tokens: int, cost_usd: float) -> None:
        self.tokens += input_tokens + output_tokens
        self.cost_usd += cost_usd
        if self.tokens > self.max_tokens:
            raise BudgetExceeded(f"max_tokens exceeded ({self.tokens}/{self.max_tokens})")
        if self.cost_usd > self.max_cost_usd:
            raise BudgetExceeded(f"max_cost_usd exceeded ({self.cost_usd:.6f}/{self.max_cost_usd})")


@dataclass
class CircuitBreaker:
    max_policy_denials: int = 3
    max_tool_errors: int = 3
    policy_denials: int = 0
    tool_errors: int = 0
    injection_flags: int = 0
    open: bool = False
    reason: str | None = None
    events: list[str] = field(default_factory=list)

    def record_policy_denial(self, rule_id: str) -> None:
        self.policy_denials += 1
        self.events.append(f"policy_denial:{rule_id}")
        if self.policy_denials >= self.max_policy_denials:
            self._trip(f"repeated policy denials ({self.policy_denials})")

    def record_tool_error(self, tool_name: str) -> None:
        self.tool_errors += 1
        self.events.append(f"tool_error:{tool_name}")
        if self.tool_errors >= self.max_tool_errors:
            self._trip(f"repeated tool errors ({self.tool_errors})")

    def record_injection(self, source: str) -> None:
        self.injection_flags += 1
        self.events.append(f"injection:{source}")

    def assert_closed(self) -> None:
        if self.open:
            raise CircuitOpen(self.reason or "circuit breaker open")

    def _trip(self, reason: str) -> None:
        self.open = True
        self.reason = reason
        raise CircuitOpen(reason)
