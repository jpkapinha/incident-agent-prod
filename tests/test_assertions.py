from __future__ import annotations

import base64
import json
from datetime import UTC, datetime
from typing import Any

import pytest
from typer.testing import CliRunner

from incident_agent.cli import app as cli_app
from incident_agent.clock import FrozenClock
from incident_agent.governance.assertions import (
    CallerAssertionError,
    encode_unverified,
    mint_caller_assertion,
    verify_caller_assertion,
)
from incident_agent.governance.identity import CallerContext, IdentityError
from incident_agent.models import Role

KEY = "test-signing-key-not-secret-0123456789"
ISSUER = "https://idp.example.test"
AUDIENCE = "incident-agent"
NOW = datetime(2026, 3, 18, 15, 0, tzinfo=UTC)

CALLER = CallerContext(
    user_id="responder-alpha",
    tenant_id="tenant-alpha",
    role=Role.RESPONDER,
    scopes=("telemetry:read", "deployments:read"),
    allowed_services=("checkout-api",),
    session_id="sess-1",
)


def _claims(**overrides: Any) -> dict[str, Any]:
    now = int(NOW.timestamp())
    claims: dict[str, Any] = {
        "iss": ISSUER,
        "aud": AUDIENCE,
        "sub": "responder-alpha",
        "tenant_id": "tenant-alpha",
        "role": "responder",
        "allowed_services": ["checkout-api"],
        "sid": "sess-1",
        "iat": now,
        "nbf": now,
        "exp": now + 300,
    }
    claims.update(overrides)
    return claims


def _verify(token: str, *, clock: FrozenClock | None = None) -> CallerContext:
    return verify_caller_assertion(
        token, signing_key=KEY, issuer=ISSUER, audience=AUDIENCE, clock=clock or FrozenClock(NOW)
    )


def _b64(data: dict[str, Any]) -> str:
    return base64.urlsafe_b64encode(json.dumps(data).encode()).rstrip(b"=").decode()


def test_valid_assertion_builds_caller_from_claims() -> None:
    token = mint_caller_assertion(CALLER, signing_key=KEY, issuer=ISSUER, audience=AUDIENCE, clock=FrozenClock(NOW))
    assert _verify(token) == CALLER


def test_missing_scopes_default_to_role_scopes() -> None:
    caller = _verify(encode_unverified({"alg": "HS256"}, _claims(), signing_key=KEY))
    assert "mutations:write" in caller.scopes


def test_expired_assertion_rejected() -> None:
    token = mint_caller_assertion(CALLER, signing_key=KEY, issuer=ISSUER, audience=AUDIENCE, clock=FrozenClock(NOW))
    later = FrozenClock(NOW)
    later.advance(300 + 31)
    with pytest.raises(CallerAssertionError, match="expired"):
        _verify(token, clock=later)


def test_not_yet_valid_assertion_rejected() -> None:
    token = encode_unverified({"alg": "HS256"}, _claims(nbf=int(NOW.timestamp()) + 600), signing_key=KEY)
    with pytest.raises(CallerAssertionError, match="not valid yet"):
        _verify(token)


def test_overlong_lifetime_rejected() -> None:
    token = encode_unverified({"alg": "HS256"}, _claims(exp=int(NOW.timestamp()) + 86_400), signing_key=KEY)
    with pytest.raises(CallerAssertionError, match="lifetime"):
        _verify(token)


@pytest.mark.parametrize(
    ("overrides", "message"),
    [
        ({"aud": "some-other-service"}, "audience"),
        ({"aud": ["a", "b"]}, "audience"),
        ({"iss": "https://evil.example.test"}, "issuer"),
    ],
)
def test_wrong_audience_or_issuer_rejected(overrides: dict[str, Any], message: str) -> None:
    token = encode_unverified({"alg": "HS256"}, _claims(**overrides), signing_key=KEY)
    with pytest.raises(CallerAssertionError, match=message):
        _verify(token)


def test_tampered_payload_rejected() -> None:
    token = mint_caller_assertion(CALLER, signing_key=KEY, issuer=ISSUER, audience=AUDIENCE, clock=FrozenClock(NOW))
    head, _body, signature = token.split(".")
    forged = _b64(_claims(tenant_id="tenant-beta", role="admin", allowed_services=["*"]))
    with pytest.raises(CallerAssertionError, match="signature"):
        _verify(f"{head}.{forged}.{signature}")


def test_wrong_key_rejected() -> None:
    token = encode_unverified({"alg": "HS256"}, _claims(), signing_key="attacker-key-also-not-secret-000000")
    with pytest.raises(CallerAssertionError, match="signature"):
        _verify(token)


def test_alg_none_rejected() -> None:
    token = f"{_b64({'alg': 'none', 'typ': 'JWT'})}.{_b64(_claims())}."
    with pytest.raises(CallerAssertionError, match="alg"):
        _verify(token)


def test_alg_rs256_header_rejected_even_with_valid_hmac() -> None:
    # Classic key-confusion shape: correct HMAC, but the header claims another algorithm.
    token = encode_unverified({"alg": "RS256", "typ": "JWT"}, _claims(), signing_key=KEY)
    with pytest.raises(CallerAssertionError, match="alg"):
        _verify(token)


@pytest.mark.parametrize("claim", ["sub", "tenant_id", "role", "allowed_services", "sid", "exp", "aud", "iss"])
def test_missing_required_claim_rejected(claim: str) -> None:
    claims = _claims()
    del claims[claim]
    token = encode_unverified({"alg": "HS256"}, claims, signing_key=KEY)
    with pytest.raises(CallerAssertionError, match=claim):
        _verify(token)


@pytest.mark.parametrize("token", ["", "a.b", "a.b.c.d", "!!!.###.$$$"])
def test_malformed_tokens_rejected(token: str) -> None:
    with pytest.raises(IdentityError):
        _verify(token)


def test_short_signing_key_refused() -> None:
    with pytest.raises(CallerAssertionError, match="at least"):
        mint_caller_assertion(CALLER, signing_key="short", issuer=ISSUER, audience=AUDIENCE)


def test_cli_mint_assertion_round_trips(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("INCIDENT_AGENT_ASSERTION_SIGNING_KEY", KEY)
    monkeypatch.setenv("INCIDENT_AGENT_ASSERTION_ISSUER", ISSUER)
    result = CliRunner().invoke(
        cli_app,
        [
            "mint-assertion",
            "--user-id",
            "responder-alpha",
            "--tenant-id",
            "tenant-alpha",
            "--allowed-services",
            "checkout-api",
            "--session-id",
            "sess-cli",
        ],
    )
    assert result.exit_code == 0, result.output
    caller = verify_caller_assertion(result.output.strip(), signing_key=KEY, issuer=ISSUER, audience=AUDIENCE)
    assert caller.user_id == "responder-alpha"
    assert caller.session_id == "sess-cli"
