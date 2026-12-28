"""FastAPI surface for the production incident-response agent."""

from __future__ import annotations

import hmac
from typing import Any, Literal

from fastapi import Depends, FastAPI, HTTPException, Request
from pydantic import BaseModel, ConfigDict

from incident_agent.agent.production import ProductionIncidentAgent
from incident_agent.config import Settings
from incident_agent.governance.approvals import ApprovalError
from incident_agent.governance.assertions import MIN_KEY_BYTES, verify_caller_assertion
from incident_agent.governance.identity import CallerContext, IdentityError, parse_caller_headers
from incident_agent.models import IncidentAlert
from incident_agent.runtime import Runtime, build_runtime
from incident_agent.telemetry.store import load_fixtures

app = FastAPI(title="Incident Agent", version="0.1.0")
_runtime: Runtime | None = None

ASSERTION_HEADER = "x-caller-assertion"
IDENTITY_HEADERS = (
    "x-user-id",
    "x-tenant-id",
    "x-role",
    "x-scopes",
    "x-allowed-services",
    "x-session-id",
)


def get_runtime() -> Runtime:
    global _runtime
    if _runtime is None:
        _runtime = build_runtime(memory=False)
        if not _runtime.store.fixtures:
            change_source = _runtime.store.change_source
            _runtime.store = load_fixtures("fixtures")
            _runtime.store.change_source = change_source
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


def _require_api_auth(settings: Settings, authorization: str | None) -> None:
    """Authenticate the calling client. This says nothing about which human it acts for."""
    expected = settings.api_token
    if not expected:
        raise HTTPException(
            status_code=503,
            detail="INCIDENT_AGENT_API_TOKEN must be set when INCIDENT_AGENT_DEMO_MODE is false",
        )
    if authorization is None or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="missing bearer token")
    presented = authorization.removeprefix("Bearer ").strip()
    if not hmac.compare_digest(presented.encode("utf-8"), expected.encode("utf-8")):
        raise HTTPException(status_code=401, detail="invalid bearer token")


def _caller_from_assertion(runtime: Runtime, headers: dict[str, str]) -> CallerContext:
    """Identity comes only from a verified assertion. X-* identity headers may not contradict it."""
    settings = runtime.settings
    key = settings.assertion_signing_key.get_secret_value() if settings.assertion_signing_key else ""
    if len(key.encode("utf-8")) < MIN_KEY_BYTES or not settings.assertion_issuer:
        raise HTTPException(
            status_code=503,
            detail=(
                "INCIDENT_AGENT_ASSERTION_SIGNING_KEY (>= 32 bytes) and INCIDENT_AGENT_ASSERTION_ISSUER "
                "must be set when INCIDENT_AGENT_DEMO_MODE is false"
            ),
        )
    token = headers.get(ASSERTION_HEADER)
    if not token:
        raise HTTPException(status_code=401, detail="missing X-Caller-Assertion")
    try:
        caller = verify_caller_assertion(
            token,
            signing_key=key,
            issuer=settings.assertion_issuer,
            audience=settings.assertion_audience,
            clock=runtime.clock,
            leeway_seconds=settings.assertion_leeway_seconds,
        )
    except IdentityError as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc
    conflicts = _header_conflicts(caller, headers)
    if conflicts:
        raise HTTPException(
            status_code=401,
            detail=f"identity headers conflict with signed assertion: {', '.join(conflicts)}",
        )
    return caller


def _header_conflicts(caller: CallerContext, headers: dict[str, str]) -> list[str]:
    def as_set(value: str) -> set[str]:
        return {part.strip() for part in value.split(",") if part.strip()}

    asserted: dict[str, str | set[str]] = {
        "x-user-id": caller.user_id,
        "x-tenant-id": caller.tenant_id,
        "x-role": caller.role.value,
        "x-session-id": caller.session_id,
        "x-scopes": set(caller.scopes),
        "x-allowed-services": set(caller.allowed_services),
    }
    conflicts: list[str] = []
    for name in IDENTITY_HEADERS:
        presented = headers.get(name)
        if presented is None:
            continue
        expected = asserted[name]
        matches = as_set(presented) == expected if isinstance(expected, set) else presented.strip() == expected
        if not matches:
            conflicts.append(name)
    return conflicts


def require_caller(request: Request) -> CallerContext:
    """Resolve the caller for every protected route.

    Demo mode trusts X-* identity headers (loopback demos only). Otherwise the client must
    present the API bearer token AND a signed X-Caller-Assertion; headers are not identity.
    """
    runtime = get_runtime()
    headers = {key.lower(): value for key, value in request.headers.items()}
    if runtime.settings.demo_mode:
        try:
            return parse_caller_headers({name: headers.get(name, "") for name in IDENTITY_HEADERS})
        except (IdentityError, ValueError) as exc:
            raise HTTPException(status_code=401, detail=str(exc)) from exc
    _require_api_auth(runtime.settings, headers.get("authorization"))
    return _caller_from_assertion(runtime, headers)


@app.get("/health", response_model=HealthResponse)
def health() -> HealthResponse:
    runtime = get_runtime()
    return HealthResponse(
        status="ok",
        provider=runtime.settings.llm_provider,
        demo_mode=runtime.settings.demo_mode,
    )


@app.post("/v1/incidents/triage")
def triage_incident(alert: IncidentAlert, caller: CallerContext = Depends(require_caller)) -> dict[str, Any]:
    runtime = get_runtime()
    agent = ProductionIncidentAgent(runtime)
    outcome = agent.triage(alert, caller)
    return outcome.model_dump(mode="json")


@app.get("/v1/approvals")
def list_approvals(caller: CallerContext = Depends(require_caller)) -> dict[str, Any]:
    records = get_runtime().approvals.list_records(tenant_id=caller.tenant_id)
    return {"approvals": [record.model_dump(mode="json") for record in records]}


@app.post("/v1/approvals/{approval_id}/decision")
def decide_approval(
    approval_id: str,
    body: ApprovalDecisionRequest,
    caller: CallerContext = Depends(require_caller),
) -> dict[str, Any]:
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
def verify_audit(caller: CallerContext = Depends(require_caller)) -> dict[str, Any]:
    del caller
    return get_runtime().audit.verify_chain().model_dump()


@app.get("/v1/audit/{trace_id}")
def get_audit(trace_id: str, caller: CallerContext = Depends(require_caller)) -> dict[str, Any]:
    events = [event for event in get_runtime().audit.events_for_trace(trace_id) if event.tenant_id == caller.tenant_id]
    if not events:
        raise HTTPException(status_code=404, detail="trace not found")
    return {"trace_id": trace_id, "events": [event.model_dump(mode="json") for event in events]}
