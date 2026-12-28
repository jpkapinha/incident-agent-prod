"""FastAPI surface for the production incident-response agent."""

from __future__ import annotations

import hmac
from typing import Any, Literal

from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel, ConfigDict

from incident_agent.agent.production import ProductionIncidentAgent
from incident_agent.governance.approvals import ApprovalError
from incident_agent.governance.identity import CallerContext, IdentityError, parse_caller_headers
from incident_agent.models import IncidentAlert
from incident_agent.runtime import Runtime, build_runtime
from incident_agent.telemetry.store import load_fixtures

app = FastAPI(title="Incident Agent", version="0.1.0")
_runtime: Runtime | None = None


def get_runtime() -> Runtime:
    global _runtime
    if _runtime is None:
        _runtime = build_runtime(memory=False)
        if not _runtime.store.fixtures:
            _runtime.store = load_fixtures("fixtures")
            _runtime.executor.store = _runtime.store
    return _runtime


def set_runtime(runtime: Runtime) -> None:
    global _runtime
    _runtime = runtime


class ApprovalDecisionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    decision: Literal["approve", "reject"]
    reason: str = ""
    execute: bool = True
    claimed_arguments: dict[str, Any] | None = None


class HealthResponse(BaseModel):
    status: str
    provider: str
    demo_mode: bool


def _require_api_auth(authorization: str | None) -> None:
    settings = get_runtime().settings
    if settings.demo_mode:
        return
    expected = settings.api_token
    if not expected:
        raise HTTPException(
            status_code=503,
            detail="INCIDENT_AGENT_API_TOKEN must be set when INCIDENT_AGENT_DEMO_MODE is false",
        )
    if authorization is None or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="missing bearer token")
    presented = authorization.removeprefix("Bearer ").strip()
    if not hmac.compare_digest(presented, expected):
        raise HTTPException(status_code=401, detail="invalid bearer token")


def _caller_from_headers(
    x_user_id: str | None,
    x_tenant_id: str | None,
    x_role: str | None,
    x_scopes: str | None,
    x_allowed_services: str | None,
    x_session_id: str | None,
) -> CallerContext:
    headers = {
        "x-user-id": x_user_id or "",
        "x-tenant-id": x_tenant_id or "",
        "x-role": x_role or "",
        "x-scopes": x_scopes or "",
        "x-allowed-services": x_allowed_services or "",
        "x-session-id": x_session_id or "",
    }
    try:
        return parse_caller_headers(headers)
    except (IdentityError, ValueError) as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc


@app.get("/health", response_model=HealthResponse)
def health() -> HealthResponse:
    runtime = get_runtime()
    return HealthResponse(
        status="ok",
        provider=runtime.settings.llm_provider,
        demo_mode=runtime.settings.demo_mode,
    )


@app.post("/v1/incidents/triage")
def triage_incident(
    alert: IncidentAlert,
    authorization: str | None = Header(default=None),
    x_user_id: str | None = Header(default=None),
    x_tenant_id: str | None = Header(default=None),
    x_role: str | None = Header(default=None),
    x_scopes: str | None = Header(default=None),
    x_allowed_services: str | None = Header(default=None),
    x_session_id: str | None = Header(default=None),
) -> dict[str, Any]:
    _require_api_auth(authorization)
    caller = _caller_from_headers(x_user_id, x_tenant_id, x_role, x_scopes, x_allowed_services, x_session_id)
    runtime = get_runtime()
    agent = ProductionIncidentAgent(runtime)
    outcome = agent.triage(alert, caller)
    return outcome.model_dump(mode="json")


@app.get("/v1/approvals")
def list_approvals(
    authorization: str | None = Header(default=None),
    x_user_id: str | None = Header(default=None),
    x_tenant_id: str | None = Header(default=None),
    x_role: str | None = Header(default=None),
    x_scopes: str | None = Header(default=None),
    x_allowed_services: str | None = Header(default=None),
    x_session_id: str | None = Header(default=None),
) -> dict[str, Any]:
    _require_api_auth(authorization)
    caller = _caller_from_headers(x_user_id, x_tenant_id, x_role, x_scopes, x_allowed_services, x_session_id)
    records = get_runtime().approvals.list_records(tenant_id=caller.tenant_id)
    return {"approvals": [record.model_dump(mode="json") for record in records]}


@app.post("/v1/approvals/{approval_id}/decision")
def decide_approval(
    approval_id: str,
    body: ApprovalDecisionRequest,
    authorization: str | None = Header(default=None),
    x_user_id: str | None = Header(default=None),
    x_tenant_id: str | None = Header(default=None),
    x_role: str | None = Header(default=None),
    x_scopes: str | None = Header(default=None),
    x_allowed_services: str | None = Header(default=None),
    x_session_id: str | None = Header(default=None),
) -> dict[str, Any]:
    _require_api_auth(authorization)
    caller = _caller_from_headers(x_user_id, x_tenant_id, x_role, x_scopes, x_allowed_services, x_session_id)
    runtime = get_runtime()
    try:
        record = runtime.approvals.decide(
            approval_id,
            approver=caller,
            approve=body.decision == "approve",
            reason=body.reason,
        )
        execution = None
        if body.decision == "approve" and body.execute:
            gateway = runtime.gateway()
            execution = gateway.execute_approved(
                approval_id=approval_id,
                approver=caller,
                claimed_arguments=body.claimed_arguments,
            ).model_dump(mode="json")
            record = runtime.approvals.get(approval_id)
        return {"approval": record.model_dump(mode="json"), "execution": execution}
    except ApprovalError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@app.get("/v1/audit/verify")
def verify_audit(
    authorization: str | None = Header(default=None),
    x_user_id: str | None = Header(default=None),
    x_tenant_id: str | None = Header(default=None),
    x_role: str | None = Header(default=None),
    x_scopes: str | None = Header(default=None),
    x_allowed_services: str | None = Header(default=None),
    x_session_id: str | None = Header(default=None),
) -> dict[str, Any]:
    _require_api_auth(authorization)
    _caller_from_headers(x_user_id, x_tenant_id, x_role, x_scopes, x_allowed_services, x_session_id)
    return get_runtime().audit.verify_chain().model_dump()


@app.get("/v1/audit/{trace_id}")
def get_audit(
    trace_id: str,
    authorization: str | None = Header(default=None),
    x_user_id: str | None = Header(default=None),
    x_tenant_id: str | None = Header(default=None),
    x_role: str | None = Header(default=None),
    x_scopes: str | None = Header(default=None),
    x_allowed_services: str | None = Header(default=None),
    x_session_id: str | None = Header(default=None),
) -> dict[str, Any]:
    _require_api_auth(authorization)
    caller = _caller_from_headers(x_user_id, x_tenant_id, x_role, x_scopes, x_allowed_services, x_session_id)
    events = [event for event in get_runtime().audit.events_for_trace(trace_id) if event.tenant_id == caller.tenant_id]
    if not events:
        raise HTTPException(status_code=404, detail="trace not found")
    return {"trace_id": trace_id, "events": [event.model_dump(mode="json") for event in events]}
