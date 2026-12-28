"""Typed domain models for alerts, diagnoses, tools, and governance outcomes."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=False)


class Severity(StrEnum):
    SEV1 = "sev1"
    SEV2 = "sev2"
    SEV3 = "sev3"
    SEV4 = "sev4"


class Role(StrEnum):
    VIEWER = "viewer"
    RESPONDER = "responder"
    ONCALL_LEAD = "oncall_lead"
    ADMIN = "admin"


class PolicyEffect(StrEnum):
    ALLOW = "ALLOW"
    DENY = "DENY"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"


class ApprovalStatus(StrEnum):
    PENDING = "PENDING"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    EXPIRED = "EXPIRED"
    EXECUTED = "EXECUTED"


class IncidentAlert(StrictModel):
    alert_id: str
    tenant_id: str
    service: str
    environment: str
    severity: Severity
    summary: str
    metric_snapshot: dict[str, float]
    timestamp: datetime
    fixture_id: str | None = None


class EvidenceCitation(StrictModel):
    source: str
    excerpt: str
    reference: str


class ProposedToolCall(StrictModel):
    tool_name: str
    arguments: dict[str, Any]
    risk: Literal["none", "low", "medium", "high"] = "low"


class IncidentDiagnosis(StrictModel):
    root_cause: str
    confidence: float = Field(ge=0.0, le=1.0)
    evidence_citations: list[EvidenceCitation]
    blast_radius: str
    recommended_action: str
    proposed_tool_call: ProposedToolCall | None = None


class ToolCallRequest(StrictModel):
    tool_name: str
    arguments: dict[str, Any]
    id: str | None = None


class ToolCallResult(StrictModel):
    tool_name: str
    ok: bool
    data: dict[str, Any] = Field(default_factory=dict)
    error: str | None = None
    pending_approval_id: str | None = None
    policy_effect: PolicyEffect | None = None
    policy_rule_id: str | None = None
    idempotency_key: str | None = None
    parameter_hash: str | None = None


class LLMUsage(StrictModel):
    input_tokens: int = 0
    output_tokens: int = 0
    estimated_cost_usd: float = 0.0


class LLMMessage(StrictModel):
    role: Literal["system", "user", "assistant", "tool"]
    content: str
    name: str | None = None
    tool_call_id: str | None = None
    tool_calls: list[ToolCallRequest] = Field(default_factory=list)


class LLMResponse(StrictModel):
    content: str
    tool_calls: list[ToolCallRequest] = Field(default_factory=list)
    diagnosis: IncidentDiagnosis | None = None
    usage: LLMUsage = Field(default_factory=LLMUsage)


class TriageOutcome(StrictModel):
    trace_id: str
    diagnosis: IncidentDiagnosis
    action_result: ToolCallResult | None = None
    injection_flags: list[str] = Field(default_factory=list)
    audit_verified: bool = False
    prompt_excerpt: str = ""
    tool_trace: list[ToolCallResult] = Field(default_factory=list)
