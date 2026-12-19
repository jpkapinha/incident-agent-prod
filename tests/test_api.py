from pathlib import Path

from fastapi.testclient import TestClient

from incident_agent.api.app import app, set_runtime
from incident_agent.runtime import build_runtime
from incident_agent.telemetry.store import TelemetryStore, load_fixture_file

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"


def _client() -> tuple[TestClient, dict[str, object]]:
    payload = load_fixture_file(FIXTURES / "bad_deploy_checkout.json")
    store = TelemetryStore()
    store.load_fixture(payload)
    runtime = build_runtime(memory=True, store=store, fixtures_dir=FIXTURES)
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
    audit = client.get(f"/v1/audit/{body['trace_id']}")
    assert audit.status_code == 200
    verify = client.get("/v1/audit/verify")
    assert verify.json()["ok"] is True


def test_triage_requires_identity() -> None:
    client, payload = _client()
    response = client.post("/v1/incidents/triage", json=payload["alert"])
    assert response.status_code == 401
