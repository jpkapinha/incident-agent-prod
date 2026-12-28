# Content series roadmap

**Vibe-Coded to Production-Hardened Agents**

Each episode starts from a working demo, shows the production failure, and lands a control that can be tested without a vendor API.

## Episode 1 — Break It and Fix It

Run `poisoned_log_injection` through `NaiveIncidentAgent` and `ProductionIncidentAgent`.

The naive path leaks a bearer token into the prompt, follows an instruction found in a log line, and rolls back `payments-ledger` with process-wide admin rights.

The production path redacts the secret and isolates the log line. A gullible simulator still proposes the `payments-ledger` rollback; the policy engine denies that model-proposed hijack and queues a `checkout-api` rollback for a different approver.

Command: `make demo-ep1`.

## Episode 2 — Identity is not a system prompt

Show why "you are a helpful agent for tenant-alpha" does not stop a cross-tenant tool call. Walk through `CallerContext`, OBO execution, and the `cross_tenant_probe` fixture.

## Episode 3 — Approvals that survive retries

Cover parameter-hash binding, idempotency keys, TTL expiry, and separation of duties on Sev-1 production rollback. Replay the same approval twice and show a single mutation receipt.

## Episode 4 — Audit that can be verified

Append-only events, SHA-256 chaining, redacted arguments, and `GET /v1/audit/verify`. Tamper with one stored payload and show `verify_chain()` fail.

## Episode 5 — Evals as the release gate

Adversarial evals fail CI on any regression. Golden trajectories check root cause, evidence, policy outcome, latency, and cost across the five fixtures. Discuss what still belongs in a human review even after the suite is green.
