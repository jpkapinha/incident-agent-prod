# ADR 003: Hash-chained audit and idempotent approvals

## Status

Accepted

## Context

Production mutations need a human decision, and that decision needs a record that survives retries and later dispute. Two failure modes show up quickly in agent systems: the approved arguments are not the executed arguments, and a retry performs the mutation twice. A mutable log cannot settle either question.

## Decision

Approvals persist in SQLite with states `PENDING`, `APPROVED`, `REJECTED`, `EXPIRED`, and `EXECUTED`. Each record stores a SHA-256 hash of canonical tool name, arguments, and tenant. Execution recomputes the hash and refuses a mismatch. An idempotency key returns the original receipt on replay. Sev-1 production rollback requires a different approver with `oncall_lead` or `admin`.

Audit events are append-only. `event_hash = SHA-256(prev_hash || canonical_event)`. `verify_chain()` recomputes the chain and reports the first break. Arguments are redacted before they are written.

## Consequences

Tests can expire a frozen clock, tamper with a stored payload, and replay an approval without touching a cluster. Operators get a receipt they can re-verify offline from the event list.
