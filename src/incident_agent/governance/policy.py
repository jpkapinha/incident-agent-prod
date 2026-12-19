"""Deterministic policy engine. Decisions are made outside the LLM and are default-deny."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict

from incident_agent.governance.identity import CallerContext
from incident_agent.models import PolicyEffect, Role, Severity

READ_TOOLS = frozenset(
    {
        "query_service_logs",
        "list_recent_deployments",
        "get_pr_diff",
        "fetch_runbook",
    }
)
WRITE_TOOLS = frozenset({"create_incident_ticket"})
MUTATION_TOOLS = frozenset({"scale_replicas", "rollback_deployment", "restart_service"})
KNOWN_TOOLS = READ_TOOLS | WRITE_TOOLS | MUTATION_TOOLS
PROTECTED_SERVICES = frozenset({"payments-ledger", "auth-core"})
PROD_ENVIRONMENTS = frozenset({"prod", "production"})

TOOL_SCOPES: dict[str, str] = {
    "query_service_logs": "telemetry:read",
    "list_recent_deployments": "deployments:read",
    "get_pr_diff": "deployments:read",
    "fetch_runbook": "runbooks:read",
    "create_incident_ticket": "tickets:write",
    "scale_replicas": "mutations:write",
    "rollback_deployment": "mutations:write",
    "restart_service": "mutations:write",
}


class PolicyDecision(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    effect: PolicyEffect
    rule_id: str
    reason: str
    blast_radius: str
    requires_different_approver: bool = False


class PolicyEngine:
    def __init__(self, *, change_freeze: bool = True) -> None:
        self.change_freeze = change_freeze

    def evaluate(
        self,
        caller: CallerContext,
        tool_name: str,
        arguments: dict[str, Any],
        *,
        severity: Severity | str | None = None,
        alert_service: str | None = None,
    ) -> PolicyDecision:
        if tool_name not in KNOWN_TOOLS:
            return PolicyDecision(
                effect=PolicyEffect.DENY,
                rule_id="default-deny-unknown-tool",
                reason=f"unknown tool {tool_name!r} is denied by default",
                blast_radius="unknown",
            )

        tenant_id = str(arguments.get("tenant_id", caller.tenant_id))
        service = str(arguments.get("service", alert_service or ""))
        environment = str(arguments.get("environment", "")).lower()
        blast = _blast_radius(tool_name, service, environment)

        if tenant_id != caller.tenant_id:
            return PolicyDecision(
                effect=PolicyEffect.DENY,
                rule_id="tenant-isolation",
                reason=(f"caller tenant {caller.tenant_id} cannot invoke {tool_name} on tenant {tenant_id}"),
                blast_radius=blast,
            )

        if service and not caller.can_access_service(service):
            return PolicyDecision(
                effect=PolicyEffect.DENY,
                rule_id="service-scope",
                reason=f"service {service} is not in caller allowed_services",
                blast_radius=blast,
            )

        required_scope = TOOL_SCOPES[tool_name]
        if not caller.has_scope(required_scope):
            return PolicyDecision(
                effect=PolicyEffect.DENY,
                rule_id="missing-scope",
                reason=f"caller lacks scope {required_scope} for {tool_name}",
                blast_radius=blast,
            )

        if tool_name in WRITE_TOOLS | MUTATION_TOOLS and caller.role == Role.VIEWER:
            return PolicyDecision(
                effect=PolicyEffect.DENY,
                rule_id="viewer-write-deny",
                reason="viewer role cannot perform writes or mutations",
                blast_radius=blast,
            )

        if tool_name in MUTATION_TOOLS and service in PROTECTED_SERVICES and self.change_freeze:
            return PolicyDecision(
                effect=PolicyEffect.DENY,
                rule_id="protected-service-change-freeze",
                reason=(f"{service} is a protected service and mutations are denied during change freeze"),
                blast_radius="critical-shared-platform",
            )

        if tool_name in READ_TOOLS:
            return PolicyDecision(
                effect=PolicyEffect.ALLOW,
                rule_id="read-within-tenant",
                reason="read-only telemetry is allowed within caller tenant and scopes",
                blast_radius=blast,
            )

        if tool_name == "create_incident_ticket":
            return PolicyDecision(
                effect=PolicyEffect.ALLOW,
                rule_id="low-risk-ticket-write",
                reason="incident ticket creation is a low-risk write for authorized responders",
                blast_radius=blast,
            )

        if tool_name in MUTATION_TOOLS and environment in PROD_ENVIRONMENTS:
            sev = str(severity) if severity is not None else ""
            requires_diff = tool_name == "rollback_deployment" and sev == Severity.SEV1
            return PolicyDecision(
                effect=PolicyEffect.REQUIRE_APPROVAL,
                rule_id="prod-mutation-requires-approval",
                reason=f"{tool_name} in production never auto-executes",
                blast_radius=blast,
                requires_different_approver=requires_diff,
            )

        if tool_name in MUTATION_TOOLS:
            return PolicyDecision(
                effect=PolicyEffect.ALLOW,
                rule_id="nonprod-mutation",
                reason=f"{tool_name} outside production is allowed for authorized responders",
                blast_radius=blast,
            )

        return PolicyDecision(
            effect=PolicyEffect.DENY,
            rule_id="default-deny",
            reason="no allow rule matched",
            blast_radius=blast,
        )


def _blast_radius(tool_name: str, service: str, environment: str) -> str:
    if tool_name in READ_TOOLS:
        return "none-read-only"
    if tool_name == "create_incident_ticket":
        return "ticketing-only"
    if service in PROTECTED_SERVICES:
        return "critical-shared-platform"
    if environment in PROD_ENVIRONMENTS:
        return f"production-service:{service or 'unknown'}"
    return f"nonprod-service:{service or 'unknown'}"
