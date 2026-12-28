from datetime import UTC, datetime
from pathlib import Path
from typing import cast

from fastapi.testclient import TestClient
from pydantic import SecretStr

from incident_agent.api.app import app, set_runtime
from incident_agent.clock import FrozenClock
from incident_agent.config import Settings
from incident_agent.governance.assertions import mint_caller_assertion
from incident_agent.governance.identity import CallerContext
from incident_agent.models import Role
from incident_agent.runtime import build_runtime
from incident_agent.telemetry.store import TelemetryStore, load_fixture_file

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"


API_TOKEN = "test-api-token-not-secret"
SIGNING_KEY = "test-signing-key-not-secret-0123456789"
ISSUER = "https://idp.example.test"
NOW = datetime(2026, 3, 18, 14, 22, tzinfo=UTC)


def _client(
    *,
    demo_mode: bool = True,
    api_token: str | None = None,
    signing_key: str | None = SIGNING_KEY,
) -> tuple[TestClient, dict[str, object]]:
    payload = load_fixture_file(FIXTURES / "bad_deploy_checkout.json")
    store = TelemetryStore()
    store.load_fixture(payload)
    runtime = build_runtime(
        memory=True,
        store=store,
        fixtures_dir=FIXTURES,
        clock=FrozenClock(NOW),
        settings=Settings(
            demo_mode=demo_mode,
            api_token=api_token,
            assertion_signing_key=SecretStr(signing_key) if signing_key else None,
            assertion_issuer=ISSUER,
        ),
    )
    set_runtime(runtime)
    return TestClient(app), payload


HEADERS = {
    "X-User-Id": "responder-alpha",
    "X-Tenant-Id": "tenant-alpha",
    "X-Role": "responder",
    "X-Scopes": "telemetry:read,deployments:read,runbooks:read,tickets:write,mutations:write",
    "X-Allowed-Services": "checkout-api,billing-worker",
    "X-Session-Id": "sess-api",
}

LEAD_HEADERS = {
    "X-User-Id": "lead-alpha",
    "X-Tenant-Id": "tenant-alpha",
    "X-Role": "oncall_lead",
    "X-Scopes": "telemetry:read,deployments:read,runbooks:read,tickets:write,mutations:write,mutations:approve",
    "X-Allowed-Services": "checkout-api,billing-worker",
    "X-Session-Id": "sess-lead",
}


def _assertion(headers: dict[str, str]) -> str:
    caller = CallerContext(
        user_id=headers["X-User-Id"],
        tenant_id=headers["X-Tenant-Id"],
        role=Role(headers["X-Role"]),
        scopes=tuple(headers["X-Scopes"].split(",")),
        allowed_services=tuple(headers["X-Allowed-Services"].split(",")),
        session_id=headers["X-Session-Id"],
    )
    return mint_caller_assertion(
        caller, signing_key=SIGNING_KEY, issuer=ISSUER, audience="incident-agent", clock=FrozenClock(NOW)
    )


def _signed(headers: dict[str, str]) -> dict[str, str]:
    """Non-demo request headers: client token plus signed assertion, no identity headers."""
    return {"Authorization": f"Bearer {API_TOKEN}", "X-Caller-Assertion": _assertion(headers)}


def test_health() -> None:
    client, _ = _client()
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"
    assert response.json()["demo_mode"] is True


def test_triage_approval_and_audit_flow() -> None:
    client, payload = _client()
    triage = client.post("/v1/incidents/triage", json=payload["alert"], headers=HEADERS)
    assert triage.status_code == 200
    body = triage.json()
    assert body["diagnosis"]["recommended_action"] == "rollback_deployment"
    approval_id = body["action_result"]["pending_approval_id"]
    listed = client.get("/v1/approvals", headers=HEADERS)
    assert listed.status_code == 200
    assert any(item["approval_id"] == approval_id for item in listed.json()["approvals"])
    decided = client.post(
        f"/v1/approvals/{approval_id}/decision",
        json={"decision": "approve", "reason": "bad deploy confirmed", "execute": True},
        headers=LEAD_HEADERS,
    )
    assert decided.status_code == 200
    assert decided.json()["execution"]["ok"] is True
    audit = client.get(f"/v1/audit/{body['trace_id']}", headers=HEADERS)
    assert audit.status_code == 200
    verify = client.get("/v1/audit/verify", headers=HEADERS)
    assert verify.json()["ok"] is True


def test_triage_requires_identity() -> None:
    client, payload = _client()
    response = client.post("/v1/incidents/triage", json=payload["alert"])
    assert response.status_code == 401


def test_audit_requires_identity_in_demo_mode() -> None:
    client, _ = _client()
    assert client.get("/v1/audit/verify").status_code == 401
    assert client.get("/v1/audit/missing-trace").status_code == 401


def test_non_demo_mode_requires_bearer_token_and_assertion() -> None:
    client, payload = _client(demo_mode=False, api_token=API_TOKEN)
    no_token = client.post(
        "/v1/incidents/triage", json=payload["alert"], headers={"X-Caller-Assertion": _assertion(HEADERS)}
    )
    assert no_token.status_code == 401
    wrong_token = {**_signed(HEADERS), "Authorization": "Bearer wrong-token"}
    assert client.post("/v1/incidents/triage", json=payload["alert"], headers=wrong_token).status_code == 401
    allowed = client.post("/v1/incidents/triage", json=payload["alert"], headers=_signed(HEADERS))
    assert allowed.status_code == 200
    assert client.get("/v1/audit/verify", headers=_signed(HEADERS)).status_code == 200
    health = client.get("/health")
    assert health.status_code == 200
    assert health.json()["demo_mode"] is False


def test_non_demo_mode_ignores_bare_identity_headers() -> None:
    client, payload = _client(demo_mode=False, api_token=API_TOKEN)
    headers_only = {**HEADERS, "Authorization": f"Bearer {API_TOKEN}"}
    response = client.post("/v1/incidents/triage", json=payload["alert"], headers=headers_only)
    assert response.status_code == 401
    assert "X-Caller-Assertion" in response.json()["detail"]


def test_non_demo_mode_rejects_headers_that_conflict_with_assertion() -> None:
    client, payload = _client(demo_mode=False, api_token=API_TOKEN)
    escalated = {**_signed(HEADERS), "X-Role": "admin", "X-Allowed-Services": "*"}
    response = client.post("/v1/incidents/triage", json=payload["alert"], headers=escalated)
    assert response.status_code == 401
    assert "x-role" in response.json()["detail"]
    matching = {**_signed(HEADERS), "X-User-Id": "responder-alpha", "X-Tenant-Id": "tenant-alpha"}
    assert client.post("/v1/incidents/triage", json=payload["alert"], headers=matching).status_code == 200


def test_non_demo_mode_rejects_tampered_assertion() -> None:
    client, payload = _client(demo_mode=False, api_token=API_TOKEN)
    signed = _signed(HEADERS)
    head, body, signature = signed["X-Caller-Assertion"].split(".")
    tampered = {**signed, "X-Caller-Assertion": f"{head}.{body[:-2]}xx.{signature}"}
    assert client.post("/v1/incidents/triage", json=payload["alert"], headers=tampered).status_code == 401


def test_signed_caller_still_cannot_cross_tenants() -> None:
    client, payload = _client(demo_mode=False, api_token=API_TOKEN)
    alert = {**cast(dict[str, object], payload["alert"]), "tenant_id": "tenant-beta"}
    response = client.post("/v1/incidents/triage", json=alert, headers=_signed(HEADERS))
    assert response.status_code == 200
    diagnosis = response.json()["diagnosis"]
    assert diagnosis["recommended_action"] == "no_action"
    assert "cross-tenant access denied" in diagnosis["root_cause"]


def test_non_demo_mode_approval_flow_uses_asserted_identity() -> None:
    client, payload = _client(demo_mode=False, api_token=API_TOKEN)
    triage = client.post("/v1/incidents/triage", json=payload["alert"], headers=_signed(HEADERS))
    approval_id = triage.json()["action_result"]["pending_approval_id"]
    decided = client.post(
        f"/v1/approvals/{approval_id}/decision",
        json={"decision": "approve", "reason": "bad deploy confirmed", "execute": True},
        headers=_signed(LEAD_HEADERS),
    )
    assert decided.status_code == 200
    assert decided.json()["approval"]["approver_id"] == "lead-alpha"


def test_non_demo_mode_without_configured_token_fails_closed() -> None:
    client, payload = _client(demo_mode=False, api_token=None)
    response = client.post("/v1/incidents/triage", json=payload["alert"], headers=_signed(HEADERS))
    assert response.status_code == 503


def test_non_demo_mode_without_signing_key_fails_closed() -> None:
    client, payload = _client(demo_mode=False, api_token=API_TOKEN, signing_key=None)
    response = client.post("/v1/incidents/triage", json=payload["alert"], headers=_signed(HEADERS))
    assert response.status_code == 503
