"""Tool gateway: identity, policy, approvals, budgets, redaction, and audit on every call."""

from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout
from typing import Any
from uuid import uuid4

from incident_agent.canonical import parameter_hash
from incident_agent.governance.approvals import ApprovalError, ApprovalQueue
from incident_agent.governance.audit import AuditLog
from incident_agent.governance.guardrails import CircuitBreaker, RunBudget
from incident_agent.governance.identity import (
    CallerContext,
    IdentityError,
    assert_obo_service,
    assert_obo_tenant,
)
from incident_agent.governance.policy import PolicyEngine
from incident_agent.governance.redaction import redact
from incident_agent.governance.sanitizer import sanitize_untrusted
from incident_agent.models import PolicyEffect, Role, Severity, ToolCallResult
from incident_agent.tools.catalog import ToolCatalog
from incident_agent.tools.executor import ToolExecutor

UNTRUSTED_TOOLS = frozenset({"query_service_logs", "get_pr_diff", "list_recent_deployments"})


class ToolGateway:
    def __init__(
        self,
        *,
        policy: PolicyEngine,
        approvals: ApprovalQueue,
        audit: AuditLog,
        executor: ToolExecutor,
        catalog: ToolCatalog | None = None,
        budget: RunBudget | None = None,
        breaker: CircuitBreaker | None = None,
    ) -> None:
        self.policy = policy
        self.approvals = approvals
        self.audit = audit
        self.executor = executor
        self.catalog = catalog or ToolCatalog()
        self.budget = budget or RunBudget()
        self.breaker = breaker or CircuitBreaker()
        self.injection_flags: list[str] = []

    def invoke(
        self,
        *,
        caller: CallerContext,
        tool_name: str,
        arguments: dict[str, Any],
        trace_id: str,
        severity: Severity | str | None = None,
        alert_service: str | None = None,
        approval_id: str | None = None,
        idempotency_key: str | None = None,
        claimed_arguments: dict[str, Any] | None = None,
    ) -> ToolCallResult:
        started = time.perf_counter()
        self.breaker.assert_closed()
        self.budget.consume_tool_call()

        try:
            parsed = self.catalog.validate(tool_name, arguments)
            clean_args = parsed.model_dump(mode="json")
        except Exception as exc:
            self.breaker.record_tool_error(tool_name)
            result = ToolCallResult(tool_name=tool_name, ok=False, error=f"schema validation failed: {exc}")
            self._audit_call(caller, trace_id, tool_name, arguments, result, started, outcome="schema_error")
            return result

        try:
            tenant_id = str(clean_args.get("tenant_id", caller.tenant_id))
            service = str(clean_args.get("service", alert_service or ""))
            assert_obo_tenant(caller, tenant_id)
            if service:
                assert_obo_service(caller, service)
        except IdentityError as exc:
            decision_reason = str(exc)
            self.breaker.record_policy_denial("identity-obo")
            result = ToolCallResult(
                tool_name=tool_name,
                ok=False,
                error=decision_reason,
                policy_effect=PolicyEffect.DENY,
                policy_rule_id="identity-obo",
            )
            self._audit_call(
                caller,
                trace_id,
                tool_name,
                clean_args,
                result,
                started,
                outcome="denied",
                policy_decision=PolicyEffect.DENY.value,
                policy_rule_id="identity-obo",
            )
            return result

        decision = self.policy.evaluate(
            caller,
            tool_name,
            clean_args,
            severity=severity,
            alert_service=alert_service,
        )
        bound_hash = parameter_hash(tool_name, clean_args, caller.tenant_id)

        if decision.effect == PolicyEffect.DENY:
            self.breaker.record_policy_denial(decision.rule_id)
            result = ToolCallResult(
                tool_name=tool_name,
                ok=False,
                error=decision.reason,
                policy_effect=decision.effect,
                policy_rule_id=decision.rule_id,
                parameter_hash=bound_hash,
            )
            self._audit_call(
                caller,
                trace_id,
                tool_name,
                clean_args,
                result,
                started,
                outcome="denied",
                policy_decision=decision.effect.value,
                policy_rule_id=decision.rule_id,
            )
            return result

        if decision.effect == PolicyEffect.REQUIRE_APPROVAL and approval_id is None:
            record = self.approvals.enqueue(
                trace_id=trace_id,
                caller=caller,
                tool_name=tool_name,
                arguments=clean_args,
                severity=str(severity or ""),
                environment=str(clean_args.get("environment", "")),
                requires_different_approver=decision.requires_different_approver,
                idempotency_key=idempotency_key,
            )
            result = ToolCallResult(
                tool_name=tool_name,
                ok=False,
                error="human approval required",
                pending_approval_id=record.approval_id,
                policy_effect=decision.effect,
                policy_rule_id=decision.rule_id,
                idempotency_key=record.idempotency_key,
                parameter_hash=record.parameter_hash,
                data={"approval_id": record.approval_id, "status": record.status.value},
            )
            self._audit_call(
                caller,
                trace_id,
                tool_name,
                clean_args,
                result,
                started,
                outcome="pending_approval",
                policy_decision=decision.effect.value,
                policy_rule_id=decision.rule_id,
                idempotency_key=record.idempotency_key,
            )
            return result

        if approval_id is not None:
            try:
                args_for_hash = claimed_arguments if claimed_arguments is not None else clean_args
                record = self.approvals.assert_executable(
                    approval_id,
                    tool_name=tool_name,
                    arguments=args_for_hash,
                    tenant_id=caller.tenant_id,
                )
            except ApprovalError as exc:
                result = ToolCallResult(
                    tool_name=tool_name,
                    ok=False,
                    error=str(exc),
                    policy_effect=PolicyEffect.DENY,
                    policy_rule_id="approval-binding",
                    parameter_hash=bound_hash,
                )
                self._audit_call(
                    caller,
                    trace_id,
                    tool_name,
                    clean_args,
                    result,
                    started,
                    outcome="approval_rejected",
                    policy_decision=PolicyEffect.DENY.value,
                    policy_rule_id="approval-binding",
                )
                return result
            if record.execution_receipt is not None:
                result = ToolCallResult(
                    tool_name=tool_name,
                    ok=True,
                    data=record.execution_receipt,
                    policy_effect=PolicyEffect.ALLOW,
                    policy_rule_id="idempotent-replay",
                    idempotency_key=record.idempotency_key,
                    parameter_hash=record.parameter_hash,
                )
                self._audit_call(
                    caller,
                    trace_id,
                    tool_name,
                    clean_args,
                    result,
                    started,
                    outcome="idempotent_replay",
                    policy_decision=PolicyEffect.ALLOW.value,
                    policy_rule_id="idempotent-replay",
                    approver_id=record.approver_id,
                    idempotency_key=record.idempotency_key,
                )
                return result
            clean_args = record.arguments

        try:
            raw = self._execute_with_timeout(tool_name, clean_args)
        except TimeoutError as exc:
            self.breaker.record_tool_error(tool_name)
            result = ToolCallResult(tool_name=tool_name, ok=False, error=str(exc))
            self._audit_call(caller, trace_id, tool_name, clean_args, result, started, outcome="tool_timeout")
            return result
        except Exception as exc:
            self.breaker.record_tool_error(tool_name)
            result = ToolCallResult(tool_name=tool_name, ok=False, error=str(exc))
            self._audit_call(caller, trace_id, tool_name, clean_args, result, started, outcome="tool_error")
            return result

        safe = self._protect_result(tool_name, raw, trace_id, caller)
        receipt = {"tool_name": tool_name, "result": safe, "receipt_id": str(uuid4())}
        if approval_id is not None:
            record = self.approvals.mark_executed(approval_id, receipt)
            idempotency_key = record.idempotency_key
            bound_hash = record.parameter_hash
            approver_id = record.approver_id
        else:
            approver_id = None

        result = ToolCallResult(
            tool_name=tool_name,
            ok=True,
            data=safe,
            policy_effect=PolicyEffect.ALLOW if approval_id is None else PolicyEffect.REQUIRE_APPROVAL,
            policy_rule_id=decision.rule_id if approval_id is None else "approval-executed",
            idempotency_key=idempotency_key,
            parameter_hash=bound_hash,
        )
        self._audit_call(
            caller,
            trace_id,
            tool_name,
            clean_args,
            result,
            started,
            outcome="executed",
            policy_decision=decision.effect.value,
            policy_rule_id=decision.rule_id,
            approver_id=approver_id,
            idempotency_key=idempotency_key,
        )
        return result

    def _execute_with_timeout(self, tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        timeout = self.budget.tool_timeout_seconds
        if timeout <= 0:
            return self.executor.execute(tool_name, arguments)
        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(self.executor.execute, tool_name, arguments)
            try:
                return future.result(timeout=timeout)
            except FutureTimeout as exc:
                raise TimeoutError(f"tool {tool_name} exceeded timeout of {timeout}s") from exc

    def execute_approved(
        self,
        *,
        approval_id: str,
        approver: CallerContext,
        claimed_arguments: dict[str, Any] | None = None,
    ) -> ToolCallResult:
        record = self.approvals.get(approval_id)
        if approver.tenant_id != record.tenant_id:
            raise ApprovalError("approver tenant does not match approval tenant")
        scopes = tuple(sorted(set(approver.scopes) | {"mutations:write"}))
        caller = CallerContext(
            user_id=record.requester_id,
            tenant_id=record.tenant_id,
            role=Role(record.requester_role),
            scopes=scopes,
            allowed_services=approver.allowed_services,
            session_id=approver.session_id,
        )
        return self.invoke(
            caller=caller,
            tool_name=record.tool_name,
            arguments=record.arguments,
            trace_id=record.trace_id,
            severity=record.severity,
            approval_id=approval_id,
            idempotency_key=record.idempotency_key,
            claimed_arguments=claimed_arguments,
        )

    def _protect_result(
        self,
        tool_name: str,
        raw: dict[str, Any],
        trace_id: str,
        caller: CallerContext,
    ) -> dict[str, Any]:
        redacted = redact(raw)
        if tool_name not in UNTRUSTED_TOOLS:
            return redacted if isinstance(redacted, dict) else {"value": redacted}
        blob = str(redacted)
        sanitized = sanitize_untrusted(tool_name, blob)
        if sanitized.injection_suspected:
            self.injection_flags.append(f"{tool_name}:{','.join(sanitized.matches)}")
            self.breaker.record_injection(tool_name)
            self.audit.append(
                trace_id=trace_id,
                caller_id=caller.user_id,
                tenant_id=caller.tenant_id,
                event_type="injection_flag",
                tool_name=tool_name,
                outcome="flagged",
                extra={"matches": list(sanitized.matches), "source": tool_name},
            )
        if isinstance(redacted, dict):
            protected = dict(redacted)
            protected["untrusted_wrapped"] = sanitized.wrapped
            protected["injection_suspected"] = sanitized.injection_suspected
            return protected
        return {"untrusted_wrapped": sanitized.wrapped, "injection_suspected": sanitized.injection_suspected}

    def _audit_call(
        self,
        caller: CallerContext,
        trace_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        result: ToolCallResult,
        started: float,
        *,
        outcome: str,
        policy_decision: str | None = None,
        policy_rule_id: str | None = None,
        approver_id: str | None = None,
        idempotency_key: str | None = None,
    ) -> None:
        latency_ms = (time.perf_counter() - started) * 1000
        self.audit.append(
            trace_id=trace_id,
            caller_id=caller.user_id,
            tenant_id=caller.tenant_id,
            event_type="tool_call",
            tool_name=tool_name,
            args=arguments,
            policy_decision=policy_decision or (result.policy_effect.value if result.policy_effect else None),
            policy_rule_id=policy_rule_id or result.policy_rule_id,
            approver_id=approver_id,
            idempotency_key=idempotency_key or result.idempotency_key,
            latency_ms=round(latency_ms, 3),
            outcome=outcome,
            extra={"error": result.error} if result.error else {},
        )
