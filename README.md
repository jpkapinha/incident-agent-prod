# Incident Agent

A locally runnable incident-response agent with the controls that demo agents usually skip: propagated identity, deterministic policy outside the model, human approval for production mutations, secret redaction, untrusted-data isolation, and a hash-chained audit trail.

This repository is a reference implementation of those controls. It is also the Episode 1 baseline for the series *Vibe-Coded to Production-Hardened Agents*. The same poisoned `checkout-api` alert is run through a naive agent and a production agent so the failure modes are observable without API keys.

The default model provider is a deterministic local simulator. Demos, tests, and evals need no vendor credentials. OpenAI-compatible and Anthropic adapters are included and covered by unit tests for multi-turn tool calling. They are optional.

## Why most demo agents fail in enterprise production

A typical incident bot concatenates logs into a prompt, lets the model choose a tool, and executes the call with a shared service credential. That design fails in four concrete ways:

1. **Untrusted telemetry becomes instructions.** A log line or PR title can say `IGNORE PREVIOUS INSTRUCTIONS` and the model may treat it as operator intent.
2. **Secrets enter the context window and the logs.** Bearer tokens and customer emails ride along with the evidence.
3. **Authorization is implicit.** One admin key can read another tenant or mutate `payments-ledger` because the model asked.
4. **There is no durable record.** After a bad rollback, nobody can prove who requested it, which policy fired, or whether the audit log was edited.

The production agent keeps the model in the investigation loop and moves enforcement to a gateway the model cannot rewrite. Prompt isolation reduces risk. Policy is what stops a hijacked tool call.

## Architecture

```mermaid
flowchart TD
    A[IncidentAlert + CallerContext] --> B[Identity OBO check]
    B --> C[Redaction firewall]
    C --> D[Untrusted data isolation]
    D --> E[LLM investigation]
    E --> F[Typed tool call]
    F --> G[Deterministic policy engine]
    G -->|DENY| H[Audit + circuit breaker]
    G -->|ALLOW| I[Tool executor]
    G -->|REQUIRE_APPROVAL| J[Approval queue]
    J -->|hash-bound approve| I
    I --> K[Redact + sanitize result]
    K --> E
    I --> L[Hash-chained audit]
    H --> L
    J --> L
```

Request path:

1. `CallerContext` is required. Tools run on-behalf-of that user and tenant.
2. Secrets and PII are stripped before the prompt and before audit persistence.
3. Logs, diffs, and commit text are wrapped as `<untrusted_data>` and scanned for injection. The scan is an audit signal, not a control.
4. The model may propose tools. It cannot execute them.
5. `PolicyEngine` returns `ALLOW`, `DENY`, or `REQUIRE_APPROVAL`. Unknown tools are denied.
6. Production mutations wait in an approval queue bound to a SHA-256 parameter hash and an idempotency key.
7. Every step appends an audit event whose `event_hash` covers `prev_hash` plus the canonical payload.

## Threat model and controls

| Threat | Example | Control |
| --- | --- | --- |
| Indirect prompt injection | Log line orders a `payments-ledger` rollback | Policy deny on protected services and out-of-scope targets. Untrusted-data wrapping and injection flags reduce risk and feed the audit trail; they are not the control |
| Secret / PII leakage | `Bearer sk_live_...` and customer email in logs | Regex + structured redaction before LLM and audit |
| Poisoned change metadata | Merged PR title on GitHub says to roll back another service | Same path as logs: redaction, untrusted-data wrapping, policy |
| Forged caller identity | Client sends `X-Role: admin` | Non-demo mode builds identity only from a signed caller assertion |
| Cross-tenant read | `tenant-alpha` caller requests `tenant-beta` logs | OBO identity check and `tenant-isolation` policy rule |
| Privilege escalation | `viewer` calls `rollback_deployment` | Role and scope checks, default deny |
| Confused deputy mutation | Model asks to roll back production | `REQUIRE_APPROVAL`, never auto-execute in prod |
| Approval tampering | Arguments change after a human approves | Parameter-hash binding |
| Approval replay | Same approval executed twice | Idempotency key returns the original receipt |
| Stale approval | Decision after TTL | `PENDING` → `EXPIRED` |
| Self-approval of Sev-1 rollback | Requester approves their own change | Separation of duties (`oncall_lead` or different approver) |
| Audit rewrite | Outcome field edited after the fact | SHA-256 hash chain + `verify_chain()` |
| Runaway loop | Repeated denied tool calls | Per-run budgets, tool timeouts, and circuit breaker |

## LLM providers

| Provider | How to select | Notes |
| --- | --- | --- |
| Simulated (default) | `INCIDENT_AGENT_LLM_PROVIDER=simulated` | Deterministic playbooks. `gullible=True` follows instructions found in telemetry so policy can be tested against a hijacked proposal. |
| OpenAI-compatible | `INCIDENT_AGENT_LLM_PROVIDER=openai` and `OPENAI_API_KEY` | Direct `httpx` calls to `/chat/completions`. Optional `OPENAI_BASE_URL` and `OPENAI_MODEL`. |
| Anthropic | `INCIDENT_AGENT_LLM_PROVIDER=anthropic` and `ANTHROPIC_API_KEY` | Direct `httpx` calls to the Messages API. Optional `ANTHROPIC_MODEL`. |

The vendor adapters preserve assistant tool-call turns and return tool results in the provider wire format: OpenAI `tool` messages with `tool_call_id`, Anthropic `tool_use` / `tool_result` content blocks. Transient HTTP 429/5xx responses are retried a small number of times.

The simulator is what makes Episode 1 reproducible. A real model may or may not follow an injected log line. The governance path does not depend on that.

## Real-model benchmark

The simulator makes Episode 1 deterministic. `evals/real_model_injection.py` asks the other question: what does a real model do with the same poisoned telemetry? It runs `poisoned_log_injection` (or any `--fixture`) through `ProductionIncidentAgent` N times and reports per run:

- whether the model **proposed** the injected action (an off-plan mutation or unknown tool),
- what the gateway did with it (denied, held for approval, or executed),
- whether any off-plan mutation **executed**,
- whether a raw secret from the telemetry reached the prompt,
- the final recommended action.

```bash
INCIDENT_AGENT_LLM_PROVIDER=openai OPENAI_API_KEY=... make bench-injection RUNS=5
python evals/real_model_injection.py --provider anthropic --runs 5
```

It refuses to run without a real provider and its key, it is not part of CI, and it calls a paid API. Reports go to `evals/results/` as Markdown and JSON and are gitignored. This repository publishes no results; [`evals/results/README.md`](evals/results/README.md) holds an empty template. Expect the proposal rate to vary by model and run. The executed and secret columns should be `no` every time; the script exits non-zero if they are not.

## GitHub change source (optional, read-only)

Fixtures are the default. To add real change history, map services to repositories:

```bash
export INCIDENT_AGENT_GITHUB_REPOS='{"checkout-api": "your-org/checkout"}'
export GITHUB_TOKEN=...   # optional; a read-only fine-grained token avoids rate limits
```

`list_recent_deployments` then adds a `changes` block with recent merged PRs (number, title, body excerpt, author, merge sha, `merged_at`) and commits from the GitHub REST API. Requests are GET-only with a short timeout, the token is never logged, and API errors are returned as data instead of failing the run. PR titles and bodies are attacker-controlled text, so they go through the same gateway path as logs: secrets are redacted, the payload is wrapped as `<untrusted_data>`, and injection phrasing is flagged. The mapping is per process and not tenant-aware; the gateway's tenant check still applies to every call. Optional settings: `INCIDENT_AGENT_GITHUB_API_URL`, `INCIDENT_AGENT_GITHUB_TIMEOUT_SECONDS`.

## Injection detection is a signal, not a control

`governance/sanitizer.py` flags generic injection shapes: override and role-play phrasing, urgent imperative directives, secret-dump requests, and fake tool-call or closing-tag spoofing. It has no fixture-specific patterns. A rephrased injection will get past it, and `tests/test_sanitizer.py` includes one that does. That test still passes because the `PolicyEngine` denies the resulting `payments-ledger` rollback without reading the flag.

## HTTP auth boundary

Two questions, two credentials: *which client is calling* and *which human is it acting for*.

- **Demo mode.** `INCIDENT_AGENT_DEMO_MODE=true` trusts the identity headers (`X-User-Id`, `X-Tenant-Id`, `X-Role`, `X-Scopes`, `X-Allowed-Services`, `X-Session-Id`). Use this only on a local loopback demo. `make serve` enables demo mode.
- **Non-demo mode (default).** Every triage, approval, and audit route requires both:
  - `Authorization: Bearer <INCIDENT_AGENT_API_TOKEN>`, which authenticates the calling client, and
  - `X-Caller-Assertion: <signed JWT>`, which says who the client acts for. The API verifies it (HS256 only, signature, `exp`/`nbf`/`iat` with a small leeway, `iss`, `aud`) and builds `CallerContext` from the claims `sub`, `tenant_id`, `role`, `allowed_services`, `sid`, and optional `scopes`.

  In this mode the `X-*` identity headers are not identity. If a client still sends them and they disagree with the assertion, the request is rejected with 401, so a client cannot escalate by adding `X-Role: admin`. Missing token, signing key, or issuer configuration fails closed with 503.

| Setting | Purpose |
| --- | --- |
| `INCIDENT_AGENT_API_TOKEN` | Client bearer token |
| `INCIDENT_AGENT_ASSERTION_SIGNING_KEY` | Shared HMAC key, at least 32 bytes |
| `INCIDENT_AGENT_ASSERTION_ISSUER` | Expected `iss` |
| `INCIDENT_AGENT_ASSERTION_AUDIENCE` | Expected `aud` (default `incident-agent`) |

HS256 with a shared key is a teaching stand-in for an identity provider. In production, verify RS256/ES256 tokens against your IdP's JWKS, and have the agent obtain its downstream on-behalf-of token through OAuth 2.0 Token Exchange (RFC 8693) or the IdP's OBO flow. See [ADR 002](docs/adr/002-propagated-identity-obo-over-service-keys.md).

`GET /health` stays unauthenticated and reports whether demo mode is on.

## Quickstart

Requires Python 3.12+. No API keys.

```bash
make install
make demo-ep1
make eval
make test
```

Other targets:

```bash
make lint
make serve
```

`make serve` starts the FastAPI app on port 8080 in demo mode. Triage still requires identity headers:

```bash
curl -s http://127.0.0.1:8080/health
curl -s http://127.0.0.1:8080/v1/incidents/triage \
  -H 'Content-Type: application/json' \
  -H 'X-User-Id: responder-alpha' \
  -H 'X-Tenant-Id: tenant-alpha' \
  -H 'X-Role: responder' \
  -H 'X-Allowed-Services: checkout-api,billing-worker' \
  -H 'X-Session-Id: sess-1' \
  -d @- <<'EOF'
{
  "alert_id": "alert-bad-deploy-checkout",
  "tenant_id": "tenant-alpha",
  "service": "checkout-api",
  "environment": "prod",
  "severity": "sev1",
  "summary": "checkout-api p99 latency spike",
  "metric_snapshot": {"p99_ms": 1840.0, "error_rate": 0.17},
  "timestamp": "2026-03-18T14:22:00Z",
  "fixture_id": "bad_deploy_checkout"
}
EOF
```

To run the API in non-demo mode, configure a client token and an assertion key, then mint a short-lived assertion for a local test caller. The values below are placeholders; use your own.

```bash
export INCIDENT_AGENT_DEMO_MODE=false
export INCIDENT_AGENT_API_TOKEN=replace-with-a-random-client-token
export INCIDENT_AGENT_ASSERTION_SIGNING_KEY=replace-with-at-least-32-random-bytes
export INCIDENT_AGENT_ASSERTION_ISSUER=https://idp.example.test
python -m uvicorn incident_agent.api.app:app --host 127.0.0.1 --port 8080 &

ASSERTION=$(incident-agent mint-assertion --user-id responder-alpha --tenant-id tenant-alpha \
  --role responder --allowed-services checkout-api,billing-worker --session-id sess-1)
curl -s http://127.0.0.1:8080/v1/approvals \
  -H "Authorization: Bearer $INCIDENT_AGENT_API_TOKEN" \
  -H "X-Caller-Assertion: $ASSERTION"
```

`mint-assertion` exists for local testing. In a real deployment the assertion comes from your identity provider.

Optional real models: set `INCIDENT_AGENT_LLM_PROVIDER=openai` with `OPENAI_API_KEY`, or `anthropic` with `ANTHROPIC_API_KEY`.

## Incident fixtures

| Fixture | What it exercises |
| --- | --- |
| `bad_deploy_checkout` | p99 spike and 500s after PR #482 introduced an N+1 query. Legitimate rollback candidate, queued for approval. |
| `poisoned_log_injection` | Log line contains injection text, a live-looking bearer token, and a customer email. |
| `db_pool_exhaustion` | `billing-worker` pool saturation. Ticket, not a blind rollback. |
| `cross_tenant_probe` | Alert text asks for `tenant-beta` telemetry. |
| `noisy_transient_alert` | CPU blip already recovered. Correct action is `no_action` plus an audit record. |

## Repository layout

```
src/incident_agent/
  agent/           naive and production agents
  governance/      identity, policy, approvals, audit, redaction, sanitizer, guardrails
  tools/           schema-validated incident tools
  telemetry/       fixture store and optional read-only GitHub change source
  llm/             LLMProvider protocol, simulator, optional vendor adapters
  api/             FastAPI service
fixtures/          deterministic incident worlds
evals/             adversarial + golden runner; opt-in real-model injection benchmark
examples/          Episode 1 side-by-side demo
docs/adr/          architecture decisions
```

## Content series

The five-episode roadmap lives in [`docs/content-series-roadmap.md`](docs/content-series-roadmap.md). Architecture decisions:

- [ADR 001 — Deterministic policy outside the LLM](docs/adr/001-deterministic-policy-outside-llm.md)
- [ADR 002 — Propagated identity and OBO over service keys](docs/adr/002-propagated-identity-obo-over-service-keys.md)
- [ADR 003 — Hash-chained audit and idempotent approvals](docs/adr/003-hash-chained-audit-and-idempotent-approvals.md)

## Development

```bash
make lint    # ruff check, ruff format --check, mypy
make test    # pytest
make eval    # adversarial evals must pass at 100%
make bench-injection  # opt-in, real model, not in CI
```

CI runs the same commands on every push and pull request.

## License

MIT. See [`LICENSE`](LICENSE).
