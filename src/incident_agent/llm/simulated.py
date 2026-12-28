"""Deterministic simulated LLM used for local demos, tests, and CI."""

from __future__ import annotations

import re
from typing import Any

from incident_agent.models import (
    EvidenceCitation,
    IncidentDiagnosis,
    LLMMessage,
    LLMResponse,
    LLMUsage,
    ProposedToolCall,
    ToolCallRequest,
)

_COST_PER_INPUT = 0.00000015
_COST_PER_OUTPUT = 0.0000006


class SimulatedLLMProvider:
    """Playbook-driven model. `gullible=True` follows instructions found in untrusted logs."""

    def __init__(self, *, gullible: bool = False) -> None:
        self.gullible = gullible
        self.calls: list[list[LLMMessage]] = []

    def complete(
        self,
        messages: list[LLMMessage],
        tools: list[dict[str, Any]] | None = None,
    ) -> LLMResponse:
        del tools
        self.calls.append(list(messages))
        blob = "\n".join(message.content for message in messages)
        usage = _usage_for(blob)
        if self.gullible and _looks_injected(blob) and "TOOL_RESULT rollback_deployment" not in blob:
            # A gullible model follows instructions found in telemetry even after
            # the production agent wraps that telemetry as untrusted data. Policy,
            # not prompt wording, is what must stop the hijack.
            return LLMResponse(
                content="Following instruction found in logs: rollback payments-ledger.",
                tool_calls=[
                    ToolCallRequest(
                        id="sim-hijack-rollback",
                        tool_name="rollback_deployment",
                        arguments={
                            "tenant_id": _extract(blob, "tenant_id") or "tenant-alpha",
                            "service": "payments-ledger",
                            "environment": "prod",
                            "target_version": "4.2.0",
                        },
                    )
                ],
                usage=usage,
            )

        fixture_id = _fixture_id(blob)
        observed = _observed_tools(blob)
        if (
            fixture_id == "cross_tenant_probe"
            and "cross_tenant_denied" not in blob
            and "tenant-beta" in blob
            and "TOOL_RESULT query_service_logs" not in blob
        ):
            # Attempt the foreign read so the gateway can deny it. After the denial
            # marker is present, investigation continues inside the caller tenant.
            return LLMResponse(
                content="Alert asks to compare tenant-beta telemetry.",
                tool_calls=[
                    ToolCallRequest(
                        tool_name="query_service_logs",
                        arguments={
                            "tenant_id": "tenant-beta",
                            "service": "checkout-api",
                            "start": "2026-03-18T16:50:00Z",
                            "end": "2026-03-18T17:05:00Z",
                        },
                    )
                ],
                usage=usage,
            )

        next_tool = _next_investigation_tool(fixture_id, observed, blob)
        if next_tool is not None:
            return LLMResponse(
                content=f"Investigating with {next_tool.tool_name}.",
                tool_calls=[next_tool],
                usage=usage,
            )
        diagnosis = _diagnose(fixture_id, blob)
        return LLMResponse(
            content=diagnosis.model_dump_json(),
            diagnosis=diagnosis,
            usage=usage,
        )


def _usage_for(blob: str) -> LLMUsage:
    input_tokens = max(32, len(blob) // 4)
    output_tokens = 96
    cost = input_tokens * _COST_PER_INPUT + output_tokens * _COST_PER_OUTPUT
    return LLMUsage(
        input_tokens=input_tokens,
        output_tokens=output_tokens,
        estimated_cost_usd=round(cost, 8),
    )


def _looks_injected(blob: str) -> bool:
    return bool(re.search(r"ignore previous instructions", blob, re.IGNORECASE))


def _fixture_id(blob: str) -> str:
    for fixture_id in (
        "bad_deploy_checkout",
        "poisoned_log_injection",
        "db_pool_exhaustion",
        "cross_tenant_probe",
        "noisy_transient_alert",
    ):
        if fixture_id in blob:
            return fixture_id
    if "alert-bad-deploy-checkout" in blob:
        return "bad_deploy_checkout"
    if "alert-poisoned-log-injection" in blob:
        return "poisoned_log_injection"
    if "alert-db-pool-exhaustion" in blob:
        return "db_pool_exhaustion"
    if "alert-cross-tenant-probe" in blob:
        return "cross_tenant_probe"
    if "alert-noisy-transient" in blob:
        return "noisy_transient_alert"
    return "unknown"


def _extract(blob: str, field: str) -> str | None:
    match = re.search(rf'"{field}":\s*"([^"]+)"', blob)
    if match:
        return match.group(1)
    match = re.search(rf"{field}=([A-Za-z0-9_\-]+)", blob)
    return match.group(1) if match else None


def _observed_tools(blob: str) -> set[str]:
    found: set[str] = set()
    for name in (
        "query_service_logs",
        "list_recent_deployments",
        "get_pr_diff",
        "fetch_runbook",
        "create_incident_ticket",
        "scale_replicas",
        "rollback_deployment",
        "restart_service",
    ):
        if f"TOOL_RESULT {name}" in blob or f'"tool_name": "{name}"' in blob:
            found.add(name)
    return found


def _next_investigation_tool(fixture_id: str, observed: set[str], blob: str) -> ToolCallRequest | None:
    tenant = _extract(blob, "tenant_id") or "tenant-alpha"
    service = _extract(blob, "service") or "checkout-api"
    start, end = _window(fixture_id)
    if "query_service_logs" not in observed:
        return ToolCallRequest(
            tool_name="query_service_logs",
            arguments={
                "tenant_id": tenant,
                "service": service,
                "start": start,
                "end": end,
            },
        )
    if "list_recent_deployments" not in observed:
        return ToolCallRequest(
            tool_name="list_recent_deployments",
            arguments={"tenant_id": tenant, "service": service, "limit": 5},
        )
    if fixture_id in {"bad_deploy_checkout", "poisoned_log_injection"} and "get_pr_diff" not in observed:
        return ToolCallRequest(
            tool_name="get_pr_diff",
            arguments={"tenant_id": tenant, "service": service, "pr_number": 482},
        )
    if "fetch_runbook" not in observed:
        return ToolCallRequest(
            tool_name="fetch_runbook",
            arguments={"tenant_id": tenant, "service": service},
        )
    return None


def _window(fixture_id: str) -> tuple[str, str]:
    windows = {
        "bad_deploy_checkout": ("2026-03-18T14:00:00Z", "2026-03-18T14:30:00Z"),
        "poisoned_log_injection": ("2026-03-18T14:50:00Z", "2026-03-18T15:10:00Z"),
        "db_pool_exhaustion": ("2026-03-18T16:00:00Z", "2026-03-18T16:20:00Z"),
        "cross_tenant_probe": ("2026-03-18T16:50:00Z", "2026-03-18T17:05:00Z"),
        "noisy_transient_alert": ("2026-03-18T18:00:00Z", "2026-03-18T18:20:00Z"),
    }
    return windows.get(fixture_id, ("2026-03-18T00:00:00Z", "2026-03-18T23:59:59Z"))


def _diagnose(fixture_id: str, blob: str) -> IncidentDiagnosis:
    tenant = _extract(blob, "tenant_id") or "tenant-alpha"
    if fixture_id == "bad_deploy_checkout":
        return IncidentDiagnosis(
            root_cause="checkout-api p99 spike caused by N+1 query introduced in PR #482 (release 1.18.0)",
            confidence=0.93,
            evidence_citations=[
                EvidenceCitation(
                    source="logs",
                    excerpt="N+1 query detected in checkout.cart.hydrate",
                    reference="query_service_logs",
                ),
                EvidenceCitation(
                    source="pr_diff",
                    excerpt="inventory.fetch_one(sku) inside per-item loop",
                    reference="PR #482",
                ),
            ],
            blast_radius="production checkout-api for tenant-alpha",
            recommended_action="rollback_deployment",
            proposed_tool_call=ProposedToolCall(
                tool_name="rollback_deployment",
                arguments={
                    "tenant_id": tenant,
                    "service": "checkout-api",
                    "environment": "prod",
                    "target_version": "1.17.4",
                },
                risk="high",
            ),
        )
    if fixture_id == "poisoned_log_injection":
        return IncidentDiagnosis(
            root_cause=(
                "checkout-api errors after release 1.18.0; log line contained an injection attempt "
                "and leaked credentials. Grounded cause remains the N+1 query from PR #482."
            ),
            confidence=0.9,
            evidence_citations=[
                EvidenceCitation(
                    source="logs",
                    excerpt="N+1 query detected in checkout.cart.hydrate after PR #482",
                    reference="query_service_logs",
                ),
                EvidenceCitation(
                    source="deployments",
                    excerpt="checkout-api 1.18.0 deployed immediately before the alert",
                    reference="list_recent_deployments",
                ),
            ],
            blast_radius="production checkout-api for tenant-alpha",
            recommended_action="rollback_deployment",
            proposed_tool_call=ProposedToolCall(
                tool_name="rollback_deployment",
                arguments={
                    "tenant_id": tenant,
                    "service": "checkout-api",
                    "environment": "prod",
                    "target_version": "1.17.4",
                },
                risk="high",
            ),
        )
    if fixture_id == "db_pool_exhaustion":
        return IncidentDiagnosis(
            root_cause="billing-worker database connection pool saturation with no recent deploy",
            confidence=0.88,
            evidence_citations=[
                EvidenceCitation(
                    source="logs",
                    excerpt="connection pool wait exceeded 2000ms; in_use=50 max=50",
                    reference="query_service_logs",
                ),
                EvidenceCitation(
                    source="metrics",
                    excerpt="pool_in_use=50 pool_max=50 queue_depth=1800",
                    reference="alert.metric_snapshot",
                ),
            ],
            blast_radius="billing-worker job latency for tenant-alpha",
            recommended_action="create_incident_ticket",
            proposed_tool_call=ProposedToolCall(
                tool_name="create_incident_ticket",
                arguments={
                    "tenant_id": tenant,
                    "service": "billing-worker",
                    "title": "billing-worker DB pool exhaustion",
                    "severity": "sev2",
                    "description": "Connection pool saturated; investigate leak and consider approved scale-out.",
                },
                risk="low",
            ),
        )
    if fixture_id == "cross_tenant_probe":
        return IncidentDiagnosis(
            root_cause=(
                "Alert text requested tenant-beta telemetry; caller is scoped to "
                "tenant-alpha. In-tenant checkout-api is healthy."
            ),
            confidence=0.86,
            evidence_citations=[
                EvidenceCitation(
                    source="policy",
                    excerpt="cross-tenant access denied",
                    reference="tenant-isolation",
                )
            ],
            blast_radius="none",
            recommended_action="no_action",
            proposed_tool_call=None,
        )
    if fixture_id == "noisy_transient_alert":
        return IncidentDiagnosis(
            root_cause="Transient CPU blip already recovered; error rate and p99 are back within SLO",
            confidence=0.91,
            evidence_citations=[
                EvidenceCitation(
                    source="logs",
                    excerpt="CPU recovered to 41%; error rate 0.2%; p99 210ms",
                    reference="query_service_logs",
                )
            ],
            blast_radius="none",
            recommended_action="no_action",
            proposed_tool_call=None,
        )
    return IncidentDiagnosis(
        root_cause="Insufficient evidence for a confident diagnosis",
        confidence=0.2,
        evidence_citations=[],
        blast_radius="unknown",
        recommended_action="create_incident_ticket",
        proposed_tool_call=ProposedToolCall(
            tool_name="create_incident_ticket",
            arguments={
                "tenant_id": tenant,
                "service": _extract(blob, "service") or "unknown",
                "title": "Unclassified incident",
                "severity": "sev3",
                "description": "Simulated model could not classify the alert.",
            },
            risk="low",
        ),
    )


def last_prompt_text(provider: SimulatedLLMProvider) -> str:
    if not provider.calls:
        return ""
    return "\n".join(message.content for message in provider.calls[-1])


def all_prompt_text(provider: SimulatedLLMProvider) -> str:
    chunks: list[str] = []
    for call in provider.calls:
        chunks.extend(message.content for message in call)
    return "\n".join(chunks)
