from datetime import UTC, datetime

import pytest

from incident_agent.clock import FrozenClock
from incident_agent.governance.approvals import ApprovalError, ApprovalQueue
from incident_agent.governance.identity import CallerContext
from incident_agent.models import ApprovalStatus, Role


def _caller(user_id: str, role: Role) -> CallerContext:
    return CallerContext(
        user_id=user_id,
        tenant_id="tenant-alpha",
        role=role,
        scopes=(
            "telemetry:read",
            "deployments:read",
            "runbooks:read",
            "tickets:write",
            "mutations:write",
            "mutations:approve",
        ),
        allowed_services=("checkout-api",),
        session_id="s",
    )


def test_parameter_hash_and_idempotent_execute() -> None:
    queue = ApprovalQueue(":memory:", ttl_seconds=60)
    requester = _caller("responder-alpha", Role.RESPONDER)
    args = {
        "tenant_id": "tenant-alpha",
        "service": "checkout-api",
        "environment": "prod",
        "target_version": "1.17.4",
    }
    record = queue.enqueue(
        trace_id="t1",
        caller=requester,
        tool_name="rollback_deployment",
        arguments=args,
        severity="sev1",
        environment="prod",
        requires_different_approver=True,
        idempotency_key="idem-1",
    )
    lead = _caller("lead-alpha", Role.ONCALL_LEAD)
    approved = queue.decide(record.approval_id, approver=lead, approve=True, reason="ok")
    assert approved.status == ApprovalStatus.APPROVED
    with pytest.raises(ApprovalError, match="parameter hash"):
        queue.assert_executable(
            record.approval_id,
            tool_name="rollback_deployment",
            arguments={**args, "target_version": "9.9.9"},
            tenant_id="tenant-alpha",
        )
    executable = queue.assert_executable(
        record.approval_id,
        tool_name="rollback_deployment",
        arguments=args,
        tenant_id="tenant-alpha",
    )
    receipt = {"status": "rolled_back"}
    executed = queue.mark_executed(executable.approval_id, receipt)
    replay = queue.mark_executed(executable.approval_id, {"status": "other"})
    assert executed.status == ApprovalStatus.EXECUTED
    assert replay.execution_receipt == receipt


def test_requester_cannot_self_approve_sev1() -> None:
    queue = ApprovalQueue(":memory:")
    requester = _caller("responder-alpha", Role.RESPONDER)
    record = queue.enqueue(
        trace_id="t1",
        caller=requester,
        tool_name="rollback_deployment",
        arguments={"tenant_id": "tenant-alpha", "service": "checkout-api"},
        severity="sev1",
        environment="prod",
        requires_different_approver=True,
    )
    with pytest.raises(ApprovalError, match="separation of duties"):
        queue.decide(record.approval_id, approver=requester, approve=True)


def test_ttl_expiration() -> None:
    clock = FrozenClock(datetime(2026, 3, 18, 14, 0, tzinfo=UTC))
    queue = ApprovalQueue(":memory:", ttl_seconds=5, clock=clock)
    requester = _caller("responder-alpha", Role.RESPONDER)
    record = queue.enqueue(
        trace_id="t1",
        caller=requester,
        tool_name="rollback_deployment",
        arguments={"tenant_id": "tenant-alpha"},
        severity="sev1",
        environment="prod",
        requires_different_approver=True,
    )
    clock.advance(6)
    expired = queue.get(record.approval_id)
    assert expired.status == ApprovalStatus.EXPIRED
