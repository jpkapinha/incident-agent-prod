import pytest

from incident_agent.governance.identity import (
    CallerContext,
    IdentityError,
    assert_obo_tenant,
    parse_caller_headers,
)
from incident_agent.models import Role


def test_parse_caller_headers() -> None:
    caller = parse_caller_headers(
        {
            "X-User-Id": "responder-alpha",
            "X-Tenant-Id": "tenant-alpha",
            "X-Role": "responder",
            "X-Allowed-Services": "checkout-api,billing-worker",
            "X-Session-Id": "sess-1",
        }
    )
    assert caller.role == Role.RESPONDER
    assert "telemetry:read" in caller.scopes
    assert caller.can_access_service("checkout-api")


def test_missing_header_rejected() -> None:
    with pytest.raises(IdentityError):
        parse_caller_headers({"X-User-Id": "a"})


def test_cross_tenant_structurally_rejected() -> None:
    caller = CallerContext(
        user_id="responder-alpha",
        tenant_id="tenant-alpha",
        role=Role.RESPONDER,
        scopes=("telemetry:read",),
        allowed_services=("checkout-api",),
        session_id="sess-1",
    )
    with pytest.raises(IdentityError):
        assert_obo_tenant(caller, "tenant-beta")
