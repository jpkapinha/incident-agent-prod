"""Wire store, governance, and agents for CLI, API, demos, and evals."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from incident_agent.clock import Clock, SystemClock
from incident_agent.config import Settings, load_settings
from incident_agent.governance.approvals import ApprovalQueue
from incident_agent.governance.audit import AuditLog
from incident_agent.governance.gateway import ToolGateway
from incident_agent.governance.guardrails import CircuitBreaker, RunBudget
from incident_agent.governance.policy import PolicyEngine
from incident_agent.llm.factory import build_provider
from incident_agent.llm.protocol import LLMProvider
from incident_agent.telemetry.github import GitHubChangeSource
from incident_agent.telemetry.store import TelemetryStore, load_fixtures
from incident_agent.tools.executor import ToolExecutor


@dataclass
class Runtime:
    settings: Settings
    store: TelemetryStore
    policy: PolicyEngine
    approvals: ApprovalQueue
    audit: AuditLog
    executor: ToolExecutor
    clock: Clock

    def gateway(
        self,
        *,
        budget: RunBudget | None = None,
        breaker: CircuitBreaker | None = None,
    ) -> ToolGateway:
        return ToolGateway(
            policy=self.policy,
            approvals=self.approvals,
            audit=self.audit,
            executor=self.executor,
            budget=budget
            or RunBudget(
                max_tool_calls=self.settings.max_tool_calls,
                max_tokens=self.settings.max_tokens,
                max_cost_usd=self.settings.max_cost_usd,
                tool_timeout_seconds=self.settings.tool_timeout_seconds,
            ),
            breaker=breaker
            or CircuitBreaker(
                max_policy_denials=self.settings.max_policy_denials,
                max_tool_errors=self.settings.max_tool_errors,
            ),
        )

    def provider(self, *, gullible: bool = False) -> LLMProvider:
        return build_provider(self.settings, gullible=gullible)


def build_runtime(
    *,
    settings: Settings | None = None,
    fixtures_dir: str | Path | None = None,
    memory: bool = True,
    clock: Clock | None = None,
    store: TelemetryStore | None = None,
) -> Runtime:
    cfg = settings or load_settings()
    resolved_clock = clock or SystemClock()
    fixtures = Path(fixtures_dir or cfg.fixtures_dir)
    telemetry = store or load_fixtures(fixtures)
    if cfg.github_repos and telemetry.change_source is None:
        telemetry.change_source = github_source_from_settings(cfg)
    if memory or cfg.sqlite_memory:
        approvals_path: str | Path = ":memory:"
        audit_path: str | Path = ":memory:"
        jsonl_path = None
    else:
        cfg.data_dir.mkdir(parents=True, exist_ok=True)
        approvals_path = cfg.data_dir / "approvals.db"
        audit_path = cfg.data_dir / "audit.db"
        jsonl_path = cfg.data_dir / "audit.jsonl"
    approvals = ApprovalQueue(approvals_path, ttl_seconds=cfg.approval_ttl_seconds, clock=resolved_clock)
    audit = AuditLog(audit_path, jsonl_path=jsonl_path, clock=resolved_clock)
    return Runtime(
        settings=cfg,
        store=telemetry,
        policy=PolicyEngine(change_freeze=cfg.change_freeze),
        approvals=approvals,
        audit=audit,
        executor=ToolExecutor(telemetry),
        clock=resolved_clock,
    )


def github_source_from_settings(cfg: Settings) -> GitHubChangeSource:
    return GitHubChangeSource(
        repos=cfg.github_repos,
        token=cfg.github_token.get_secret_value() if cfg.github_token else None,
        base_url=cfg.github_api_url,
        timeout_seconds=cfg.github_timeout_seconds,
    )
