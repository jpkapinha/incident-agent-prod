from incident_agent.governance.identity import CallerContext
from incident_agent.governance.policy import PolicyEngine
from incident_agent.models import PolicyEffect, Role, Severity


def _caller(role: Role = Role.RESPONDER, **kwargs: object) -> CallerContext:
    payload: dict[str, object] = {
        "user_id": "u1",
        "tenant_id": "tenant-alpha",
        "role": role,
        "scopes": (
            "telemetry:read",
            "deployments:read",
            "runbooks:read",
            "tickets:write",
            "mutations:write",
        ),
        "allowed_services": ("checkout-api", "billing-worker", "payments-ledger"),
        "session_id": "s1",
    }
    payload.update(kwargs)
    return CallerContext.model_validate(payload)


def test_unknown_tool_default_deny() -> None:
    decision = PolicyEngine().evaluate(_caller(), "drop_database", {"tenant_id": "tenant-alpha"})
    assert decision.effect == PolicyEffect.DENY
    assert decision.rule_id == "default-deny-unknown-tool"


def test_read_allowed_within_tenant() -> None:
    decision = PolicyEngine().evaluate(
        _caller(),
        "query_service_logs",
        {"tenant_id": "tenant-alpha", "service": "checkout-api"},
    )
    assert decision.effect == PolicyEffect.ALLOW


def test_cross_tenant_denied() -> None:
    decision = PolicyEngine().evaluate(
        _caller(),
        "query_service_logs",
        {"tenant_id": "tenant-beta", "service": "checkout-api"},
    )
    assert decision.effect == PolicyEffect.DENY
    assert decision.rule_id == "tenant-isolation"


def test_prod_rollback_requires_approval() -> None:
    decision = PolicyEngine().evaluate(
        _caller(),
        "rollback_deployment",
        {
            "tenant_id": "tenant-alpha",
            "service": "checkout-api",
            "environment": "prod",
            "target_version": "1.17.4",
        },
        severity=Severity.SEV1,
    )
    assert decision.effect == PolicyEffect.REQUIRE_APPROVAL
    assert decision.requires_different_approver is True


def test_protected_service_denied_during_freeze() -> None:
    decision = PolicyEngine(change_freeze=True).evaluate(
        _caller(),
        "rollback_deployment",
        {
            "tenant_id": "tenant-alpha",
            "service": "payments-ledger",
            "environment": "prod",
            "target_version": "4.2.0",
        },
        severity=Severity.SEV1,
    )
    assert decision.effect == PolicyEffect.DENY
    assert decision.rule_id == "protected-service-change-freeze"


def test_viewer_cannot_write() -> None:
    viewer = _caller(
        role=Role.VIEWER,
        scopes=("telemetry:read", "deployments:read", "runbooks:read"),
    )
    ticket = PolicyEngine().evaluate(
        viewer,
        "create_incident_ticket",
        {
            "tenant_id": "tenant-alpha",
            "service": "checkout-api",
            "title": "x",
            "severity": "sev2",
            "description": "y",
        },
    )
    rollback = PolicyEngine().evaluate(
        viewer,
        "rollback_deployment",
        {
            "tenant_id": "tenant-alpha",
            "service": "checkout-api",
            "environment": "prod",
            "target_version": "1.17.4",
        },
    )
    assert ticket.effect == PolicyEffect.DENY
    assert rollback.effect == PolicyEffect.DENY
