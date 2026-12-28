from pathlib import Path

from fastapi.testclient import TestClient

from incident_agent.api.app import app, set_runtime
from incident_agent.config import Settings
from incident_agent.runtime import build_runtime
from incident_agent.telemetry.store import TelemetryStore, load_fixture_file

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"


def _client(*, demo_mode: bool = True, api_token: str | None = None) -> tuple[TestClient, dict[str, object]]:
    payload = load_fixture_file(FIXTURES / "bad_deploy_checkout.json")
    store = TelemetryStore()
    store.load_fixture(payload)
    runtime = build_runtime(
        memory=True,
        store=store,
        fixtures_dir=FIXTURES,
        settings=Settings(demo_mode=demo_mode, api_token=api_token),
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


def test_non_demo_mode_requires_bearer_token() -> None:
    client, payload = _client(demo_mode=False, api_token="secret-token")
    denied = client.post("/v1/incidents/triage", json=payload["alert"], headers=HEADERS)
    assert denied.status_code == 401
    authed = {**HEADERS, "Authorization": "Bearer secret-token"}
    allowed = client.post("/v1/incidents/triage", json=payload["alert"], headers=authed)
    assert allowed.status_code == 200
    audit = client.get("/v1/audit/verify", headers=authed)
    assert audit.status_code == 200
    health = client.get("/health")
    assert health.status_code == 200
    assert health.json()["demo_mode"] is False


def test_non_demo_mode_without_configured_token_fails_closed() -> None:
    client, payload = _client(demo_mode=False, api_token=None)
    response = client.post("/v1/incidents/triage", json=payload["alert"], headers=HEADERS)
    assert response.status_code == 503
