# ADR 002: Propagated identity and OBO over service keys

## Status

Accepted

## Context

A shared admin credential makes every model decision equivalent to a platform operator. Cross-tenant reads and out-of-scope mutations become a single successful tool call. Audit records then show the service account, not the human who opened the incident.

## Decision

Callers present a `CallerContext`: `user_id`, `tenant_id`, `role`, `scopes`, `allowed_services`, and `session_id`. The tool gateway executes on-behalf-of that caller. There is no fallback admin key.

Tenant mismatch and service-scope violations are rejected at the gateway before the executor runs. HTTP triage requires the corresponding identity headers. Missing identity is a 401, not an anonymous session.

The HTTP API does not treat those headers as authentication. With `INCIDENT_AGENT_DEMO_MODE=true`, the process trusts identity headers so local demos can run without a token. That mode is for a loopback demo only. With demo mode off, every mutating and audit route requires `Authorization: Bearer $INCIDENT_AGENT_API_TOKEN`. The token authenticates the calling client. Identity headers remain the propagated OBO context supplied by that authenticated client. This repository does not integrate an identity provider.

## Consequences

Demos and evals must construct a caller. That is intentional. A fixture that asks for `tenant-beta` data while the caller is bound to `tenant-alpha` fails closed even if the model repeats the request.
