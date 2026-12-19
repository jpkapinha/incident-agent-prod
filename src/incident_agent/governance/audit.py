"""Append-only, hash-chained audit trail with integrity verification."""

from __future__ import annotations

import json
import sqlite3
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from incident_agent.canonical import GENESIS_HASH, canonical_json, sha256_hex
from incident_agent.clock import Clock, SystemClock
from incident_agent.governance.redaction import redact


class AuditEvent(BaseModel):
    model_config = ConfigDict(extra="forbid")

    event_id: str
    trace_id: str
    timestamp: datetime
    caller_id: str
    tenant_id: str
    event_type: str
    tool_name: str | None = None
    redacted_args: dict[str, Any] | None = None
    policy_decision: str | None = None
    policy_rule_id: str | None = None
    approver_id: str | None = None
    idempotency_key: str | None = None
    latency_ms: float | None = None
    input_tokens: int | None = None
    output_tokens: int | None = None
    estimated_cost_usd: float | None = None
    outcome: str
    prev_hash: str
    event_hash: str = ""
    extra: dict[str, Any] = Field(default_factory=dict)


class ChainVerification(BaseModel):
    ok: bool
    event_count: int
    broken_at: int | None = None
    reason: str | None = None


class AuditLog:
    def __init__(
        self,
        path: str | Path = ":memory:",
        *,
        jsonl_path: str | Path | None = None,
        clock: Clock | None = None,
    ) -> None:
        self.path = str(path)
        self.jsonl_path = Path(jsonl_path) if jsonl_path else None
        self.clock = clock or SystemClock()
        self._conn = sqlite3.connect(self.path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS audit_events (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                event_id TEXT UNIQUE NOT NULL,
                trace_id TEXT NOT NULL,
                payload TEXT NOT NULL,
                prev_hash TEXT NOT NULL,
                event_hash TEXT NOT NULL
            )
            """
        )
        self._conn.commit()

    def append(
        self,
        *,
        trace_id: str,
        caller_id: str,
        tenant_id: str,
        event_type: str,
        outcome: str,
        tool_name: str | None = None,
        args: dict[str, Any] | None = None,
        policy_decision: str | None = None,
        policy_rule_id: str | None = None,
        approver_id: str | None = None,
        idempotency_key: str | None = None,
        latency_ms: float | None = None,
        input_tokens: int | None = None,
        output_tokens: int | None = None,
        estimated_cost_usd: float | None = None,
        extra: dict[str, Any] | None = None,
    ) -> AuditEvent:
        prev_hash = self._latest_hash()
        event = AuditEvent(
            event_id=str(uuid.uuid4()),
            trace_id=trace_id,
            timestamp=self.clock.now(),
            caller_id=caller_id,
            tenant_id=tenant_id,
            event_type=event_type,
            tool_name=tool_name,
            redacted_args=redact(args) if args is not None else None,
            policy_decision=policy_decision,
            policy_rule_id=policy_rule_id,
            approver_id=approver_id,
            idempotency_key=idempotency_key,
            latency_ms=latency_ms,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            estimated_cost_usd=estimated_cost_usd,
            outcome=outcome,
            prev_hash=prev_hash,
            extra=redact(extra or {}),
        )
        event.event_hash = _hash_event(event)
        payload = event.model_dump(mode="json")
        self._conn.execute(
            """
            INSERT INTO audit_events (event_id, trace_id, payload, prev_hash, event_hash)
            VALUES (?, ?, ?, ?, ?)
            """,
            (event.event_id, event.trace_id, canonical_json(payload), event.prev_hash, event.event_hash),
        )
        self._conn.commit()
        if self.jsonl_path is not None:
            self.jsonl_path.parent.mkdir(parents=True, exist_ok=True)
            with self.jsonl_path.open("a", encoding="utf-8") as handle:
                handle.write(canonical_json(payload) + "\n")
        return event

    def events_for_trace(self, trace_id: str) -> list[AuditEvent]:
        rows = self._conn.execute(
            "SELECT payload FROM audit_events WHERE trace_id = ? ORDER BY seq ASC",
            (trace_id,),
        ).fetchall()
        return [AuditEvent.model_validate(json.loads(row["payload"])) for row in rows]

    def all_events(self) -> list[AuditEvent]:
        rows = self._conn.execute("SELECT payload FROM audit_events ORDER BY seq ASC").fetchall()
        return [AuditEvent.model_validate(json.loads(row["payload"])) for row in rows]

    def verify_chain(self) -> ChainVerification:
        events = self.all_events()
        expected_prev = GENESIS_HASH
        for index, event in enumerate(events):
            if event.prev_hash != expected_prev:
                return ChainVerification(
                    ok=False,
                    event_count=len(events),
                    broken_at=index,
                    reason="prev_hash does not match previous event_hash",
                )
            recomputed = _hash_event(event)
            if recomputed != event.event_hash:
                return ChainVerification(
                    ok=False,
                    event_count=len(events),
                    broken_at=index,
                    reason="event_hash does not match payload",
                )
            expected_prev = event.event_hash
        return ChainVerification(ok=True, event_count=len(events))

    def tamper_for_test(self, seq: int, mutated_outcome: str) -> None:
        """Test helper: rewrite a stored payload without recomputing hashes."""
        row = self._conn.execute("SELECT payload FROM audit_events WHERE seq = ?", (seq,)).fetchone()
        if row is None:
            raise KeyError(f"no audit event at seq {seq}")
        payload = json.loads(row["payload"])
        payload["outcome"] = mutated_outcome
        self._conn.execute(
            "UPDATE audit_events SET payload = ? WHERE seq = ?",
            (canonical_json(payload), seq),
        )
        self._conn.commit()

    def dump_text(self) -> str:
        return "\n".join(canonical_json(event.model_dump(mode="json")) for event in self.all_events())

    def close(self) -> None:
        self._conn.close()

    def _latest_hash(self) -> str:
        row = self._conn.execute("SELECT event_hash FROM audit_events ORDER BY seq DESC LIMIT 1").fetchone()
        if row is None:
            return GENESIS_HASH
        return str(row["event_hash"])


def _hash_event(event: AuditEvent) -> str:
    payload = event.model_dump(mode="json")
    payload.pop("event_hash", None)
    return sha256_hex(event.prev_hash + canonical_json(payload))
