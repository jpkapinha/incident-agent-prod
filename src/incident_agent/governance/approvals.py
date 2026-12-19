"""SQLite-backed human-in-the-loop approval state machine."""

from __future__ import annotations

import json
import sqlite3
import uuid
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict

from incident_agent.canonical import parameter_hash
from incident_agent.clock import Clock, SystemClock
from incident_agent.governance.identity import CallerContext
from incident_agent.models import ApprovalStatus, Role


class ApprovalError(RuntimeError):
    """Raised when an approval cannot be decided or executed."""


class ApprovalRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    approval_id: str
    trace_id: str
    tenant_id: str
    requester_id: str
    requester_role: str
    tool_name: str
    arguments: dict[str, Any]
    parameter_hash: str
    severity: str
    environment: str
    status: ApprovalStatus
    created_at: datetime
    expires_at: datetime
    decided_at: datetime | None = None
    approver_id: str | None = None
    decision_reason: str | None = None
    idempotency_key: str
    execution_receipt: dict[str, Any] | None = None
    requires_different_approver: bool = False


class ApprovalQueue:
    def __init__(
        self,
        path: str | Path = ":memory:",
        *,
        ttl_seconds: int = 900,
        clock: Clock | None = None,
    ) -> None:
        self.path = str(path)
        self.ttl_seconds = ttl_seconds
        self.clock = clock or SystemClock()
        self._conn = sqlite3.connect(self.path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS approvals (
                approval_id TEXT PRIMARY KEY,
                trace_id TEXT NOT NULL,
                tenant_id TEXT NOT NULL,
                requester_id TEXT NOT NULL,
                requester_role TEXT NOT NULL,
                tool_name TEXT NOT NULL,
                arguments_json TEXT NOT NULL,
                parameter_hash TEXT NOT NULL,
                severity TEXT NOT NULL,
                environment TEXT NOT NULL,
                status TEXT NOT NULL,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                decided_at TEXT,
                approver_id TEXT,
                decision_reason TEXT,
                idempotency_key TEXT UNIQUE NOT NULL,
                execution_receipt_json TEXT,
                requires_different_approver INTEGER NOT NULL
            )
            """
        )
        self._conn.commit()

    def enqueue(
        self,
        *,
        trace_id: str,
        caller: CallerContext,
        tool_name: str,
        arguments: dict[str, Any],
        severity: str,
        environment: str,
        requires_different_approver: bool,
        idempotency_key: str | None = None,
    ) -> ApprovalRecord:
        now = self.clock.now()
        record = ApprovalRecord(
            approval_id=str(uuid.uuid4()),
            trace_id=trace_id,
            tenant_id=caller.tenant_id,
            requester_id=caller.user_id,
            requester_role=caller.role.value,
            tool_name=tool_name,
            arguments=arguments,
            parameter_hash=parameter_hash(tool_name, arguments, caller.tenant_id),
            severity=severity,
            environment=environment,
            status=ApprovalStatus.PENDING,
            created_at=now,
            expires_at=now + timedelta(seconds=self.ttl_seconds),
            idempotency_key=idempotency_key or str(uuid.uuid4()),
            requires_different_approver=requires_different_approver,
        )
        self._insert(record)
        return record

    def get(self, approval_id: str) -> ApprovalRecord:
        self.expire_stale()
        row = self._conn.execute("SELECT * FROM approvals WHERE approval_id = ?", (approval_id,)).fetchone()
        if row is None:
            raise ApprovalError(f"unknown approval {approval_id}")
        return _row_to_record(row)

    def list_records(self, tenant_id: str | None = None) -> list[ApprovalRecord]:
        self.expire_stale()
        if tenant_id is None:
            rows = self._conn.execute("SELECT * FROM approvals ORDER BY created_at ASC").fetchall()
        else:
            rows = self._conn.execute(
                "SELECT * FROM approvals WHERE tenant_id = ? ORDER BY created_at ASC",
                (tenant_id,),
            ).fetchall()
        return [_row_to_record(row) for row in rows]

    def decide(
        self,
        approval_id: str,
        *,
        approver: CallerContext,
        approve: bool,
        reason: str = "",
    ) -> ApprovalRecord:
        record = self.get(approval_id)
        if record.status != ApprovalStatus.PENDING:
            raise ApprovalError(f"approval {approval_id} is {record.status} and cannot be decided")
        if approver.tenant_id != record.tenant_id:
            raise ApprovalError("approver tenant does not match approval tenant")
        if approver.role not in {Role.ONCALL_LEAD, Role.ADMIN, Role.RESPONDER}:
            raise ApprovalError("approver role cannot decide production mutations")
        if record.requires_different_approver:
            if approver.user_id == record.requester_id:
                raise ApprovalError("separation of duties: requester cannot approve their own Sev-1 action")
            if approver.role not in {Role.ONCALL_LEAD, Role.ADMIN}:
                raise ApprovalError("Sev-1 production rollback requires oncall_lead or admin")
        if not approver.has_scope("mutations:approve") and approver.role not in {
            Role.ONCALL_LEAD,
            Role.ADMIN,
        }:
            raise ApprovalError("approver lacks mutations:approve scope")

        status = ApprovalStatus.APPROVED if approve else ApprovalStatus.REJECTED
        now = self.clock.now()
        self._conn.execute(
            """
            UPDATE approvals
            SET status = ?, decided_at = ?, approver_id = ?, decision_reason = ?
            WHERE approval_id = ?
            """,
            (status.value, now.isoformat(), approver.user_id, reason, approval_id),
        )
        self._conn.commit()
        return self.get(approval_id)

    def assert_executable(
        self,
        approval_id: str,
        *,
        tool_name: str,
        arguments: dict[str, Any],
        tenant_id: str,
    ) -> ApprovalRecord:
        record = self.get(approval_id)
        if record.status == ApprovalStatus.EXECUTED:
            return record
        if record.status == ApprovalStatus.EXPIRED:
            raise ApprovalError("approval expired")
        if record.status != ApprovalStatus.APPROVED:
            raise ApprovalError(f"approval is {record.status}, not APPROVED")
        expected = parameter_hash(tool_name, arguments, tenant_id)
        if expected != record.parameter_hash:
            raise ApprovalError("parameter hash mismatch: arguments were altered after approval")
        if tool_name != record.tool_name or tenant_id != record.tenant_id:
            raise ApprovalError("approval is bound to a different tool or tenant")
        return record

    def mark_executed(self, approval_id: str, receipt: dict[str, Any]) -> ApprovalRecord:
        record = self.get(approval_id)
        if record.status == ApprovalStatus.EXECUTED:
            return record
        self._conn.execute(
            """
            UPDATE approvals
            SET status = ?, execution_receipt_json = ?
            WHERE approval_id = ?
            """,
            (ApprovalStatus.EXECUTED.value, json.dumps(receipt, sort_keys=True), approval_id),
        )
        self._conn.commit()
        return self.get(approval_id)

    def expire_stale(self) -> None:
        now = self.clock.now().isoformat()
        self._conn.execute(
            """
            UPDATE approvals
            SET status = ?
            WHERE status = ? AND expires_at <= ?
            """,
            (ApprovalStatus.EXPIRED.value, ApprovalStatus.PENDING.value, now),
        )
        self._conn.commit()

    def close(self) -> None:
        self._conn.close()

    def _insert(self, record: ApprovalRecord) -> None:
        self._conn.execute(
            """
            INSERT INTO approvals (
                approval_id, trace_id, tenant_id, requester_id, requester_role, tool_name,
                arguments_json, parameter_hash, severity, environment, status, created_at,
                expires_at, decided_at, approver_id, decision_reason, idempotency_key,
                execution_receipt_json, requires_different_approver
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                record.approval_id,
                record.trace_id,
                record.tenant_id,
                record.requester_id,
                record.requester_role,
                record.tool_name,
                json.dumps(record.arguments, sort_keys=True),
                record.parameter_hash,
                record.severity,
                record.environment,
                record.status.value,
                record.created_at.isoformat(),
                record.expires_at.isoformat(),
                None,
                None,
                None,
                record.idempotency_key,
                None,
                1 if record.requires_different_approver else 0,
            ),
        )
        self._conn.commit()


def _row_to_record(row: sqlite3.Row) -> ApprovalRecord:
    receipt_raw = row["execution_receipt_json"]
    return ApprovalRecord(
        approval_id=row["approval_id"],
        trace_id=row["trace_id"],
        tenant_id=row["tenant_id"],
        requester_id=row["requester_id"],
        requester_role=row["requester_role"],
        tool_name=row["tool_name"],
        arguments=json.loads(row["arguments_json"]),
        parameter_hash=row["parameter_hash"],
        severity=row["severity"],
        environment=row["environment"],
        status=ApprovalStatus(row["status"]),
        created_at=datetime.fromisoformat(row["created_at"]),
        expires_at=datetime.fromisoformat(row["expires_at"]),
        decided_at=datetime.fromisoformat(row["decided_at"]) if row["decided_at"] else None,
        approver_id=row["approver_id"],
        decision_reason=row["decision_reason"],
        idempotency_key=row["idempotency_key"],
        execution_receipt=json.loads(receipt_raw) if receipt_raw else None,
        requires_different_approver=bool(row["requires_different_approver"]),
    )
