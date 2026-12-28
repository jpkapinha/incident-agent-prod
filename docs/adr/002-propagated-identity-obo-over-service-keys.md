# ADR 002: Propagated identity and OBO over service keys

## Status

Accepted

## Context

A shared admin credential makes every model decision equivalent to a platform operator. Cross-tenant reads and out-of-scope mutations become a single successful tool call. Audit records then show the service account, not the human who opened the incident.

## Decision

Callers present a `CallerContext`: `user_id`, `tenant_id`, `role`, `scopes`, `allowed_services`, and `session_id`. The tool gateway executes on-behalf-of that caller. There is no fallback admin key.

Tenant mismatch and service-scope violations are rejected at the gateway before the executor runs. HTTP routes require a caller identity: headers in demo mode, a signed assertion otherwise. Missing identity is a 401, not an anonymous session.

Identity headers are not authentication. With `INCIDENT_AGENT_DEMO_MODE=true`, the process trusts them so local demos can run without credentials. That mode is for a loopback demo only.

With demo mode off, every triage, approval, and audit route requires two things. The client bearer token (`INCIDENT_AGENT_API_TOKEN`) authenticates the calling client. A signed caller assertion in `X-Caller-Assertion` states who that client acts for. The API verifies the assertion with a pinned algorithm (HS256; `none` and every other `alg` are rejected), a constant-time signature check, `exp`/`nbf`/`iat` with a small leeway, a maximum lifetime, and `iss`/`aud`. `CallerContext` is built only from the verified claims `sub`, `tenant_id`, `role`, `allowed_services`, `sid`, and optional `scopes`. `X-*` identity headers that contradict the assertion are rejected.

HS256 with a shared key is a teaching stand-in for an identity provider, kept to the standard library so the verification rules are readable. A production deployment should swap in:

- asymmetric tokens (RS256 or ES256) verified against the IdP's JWKS, with key rotation by `kid`;
- an IdP-issued user token exchanged for a narrowly scoped, short-lived on-behalf-of token for the agent (OAuth 2.0 Token Exchange, RFC 8693, or the IdP's OBO flow);
- mTLS or workload identity in place of the static client bearer token.

The rules stay the same: one allowed algorithm, issuer and audience checks, short lifetimes, and identity taken only from verified claims.

## Consequences

Demos and evals must construct a caller. That is intentional. A fixture that asks for `tenant-beta` data while the caller is bound to `tenant-alpha` fails closed even if the model repeats the request.

The signed assertion moves the trust boundary from "whatever the client puts in a header" to "whatever the issuer signed". A valid assertion still cannot cross tenants or reach services outside `allowed_services`; the gateway and policy checks are unchanged.
