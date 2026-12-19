# ADR 001: Deterministic policy outside the LLM

## Status

Accepted

## Context

Incident tools include production mutations: rollback, restart, and scale. A model that can both interpret logs and execute those tools will eventually treat untrusted text as operator intent. Prompt wording is not an authorization boundary.

## Decision

Every tool call passes through `PolicyEngine.evaluate()` before execution. The engine is a pure function of caller identity, tool name, arguments, severity, and change-freeze state. It returns `ALLOW`, `DENY`, or `REQUIRE_APPROVAL` with a stable `rule_id`.

Unknown tools are denied. Read tools are allowed only inside the caller's tenant and scopes. Production mutations never auto-execute. Protected services such as `payments-ledger` and `auth-core` are denied during change freeze. A `viewer` cannot write.

The LLM may propose a call. It cannot skip the engine.

## Consequences

Policy tests do not need a model. A hijacked completion still hits the same rules as a well-behaved one. New tools must be registered with a scope and a risk class or they remain denied.
