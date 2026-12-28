"""Signed caller assertions: a minimal HS256 JWT verifier built on the standard library.

This is a teaching stand-in for an identity provider. In production, replace the shared
HMAC key with asymmetric tokens (RS256/ES256) whose public keys come from the IdP's JWKS
endpoint, and obtain the agent's on-behalf-of token through OAuth 2.0 Token Exchange
(RFC 8693) or your IdP's OBO flow. Keep the same rules: one pinned algorithm, issuer and
audience checks, short lifetimes, and identity taken only from verified claims.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
from typing import Any

from pydantic import ValidationError

from incident_agent.clock import Clock, SystemClock
from incident_agent.governance.identity import ROLE_SCOPES, CallerContext, IdentityError
from incident_agent.models import Role

ALGORITHM = "HS256"
MIN_KEY_BYTES = 32
DEFAULT_LEEWAY_SECONDS = 30
DEFAULT_MAX_LIFETIME_SECONDS = 3600
_B64URL_ALPHABET = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")
REQUIRED_CLAIMS = ("sub", "tenant_id", "role", "allowed_services", "sid", "iss", "aud", "exp")


class CallerAssertionError(IdentityError):
    """Raised when a caller assertion is malformed, unsigned, expired, or for another audience."""


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(segment: str) -> bytes:
    if not segment or any(ch not in _B64URL_ALPHABET for ch in segment):
        raise CallerAssertionError("assertion segment is not base64url")
    padded = segment + "=" * (-len(segment) % 4)
    try:
        return base64.urlsafe_b64decode(padded)
    except (binascii.Error, ValueError) as exc:
        raise CallerAssertionError("assertion segment is not base64url") from exc


def _key_bytes(signing_key: str | bytes) -> bytes:
    key = signing_key.encode("utf-8") if isinstance(signing_key, str) else signing_key
    if len(key) < MIN_KEY_BYTES:
        raise CallerAssertionError(f"assertion signing key must be at least {MIN_KEY_BYTES} bytes")
    return key


def _sign(signing_input: bytes, key: bytes) -> bytes:
    return hmac.new(key, signing_input, hashlib.sha256).digest()


def _json_segment(segment: str, what: str) -> dict[str, Any]:
    try:
        value = json.loads(_b64url_decode(segment))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CallerAssertionError(f"assertion {what} is not JSON") from exc
    if not isinstance(value, dict):
        raise CallerAssertionError(f"assertion {what} must be a JSON object")
    return value


def mint_caller_assertion(
    caller: CallerContext,
    *,
    signing_key: str | bytes,
    issuer: str,
    audience: str,
    ttl_seconds: int = 300,
    clock: Clock | None = None,
) -> str:
    """Sign a short-lived assertion for `caller`. For local testing and demos only."""
    now = int((clock or SystemClock()).now().timestamp())
    header = {"alg": ALGORITHM, "typ": "JWT"}
    claims: dict[str, Any] = {
        "iss": issuer,
        "aud": audience,
        "sub": caller.user_id,
        "tenant_id": caller.tenant_id,
        "role": caller.role.value,
        "allowed_services": list(caller.allowed_services),
        "scopes": list(caller.scopes),
        "sid": caller.session_id,
        "iat": now,
        "nbf": now,
        "exp": now + ttl_seconds,
    }
    return encode_unverified(header, claims, signing_key=signing_key)


def encode_unverified(header: dict[str, Any], claims: dict[str, Any], *, signing_key: str | bytes) -> str:
    """Encode and HMAC-sign arbitrary header/claims. Tests use it to build hostile tokens."""
    key = _key_bytes(signing_key)
    head = _b64url_encode(json.dumps(header, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    body = _b64url_encode(json.dumps(claims, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    signature = _b64url_encode(_sign(f"{head}.{body}".encode("ascii"), key))
    return f"{head}.{body}.{signature}"


def verify_caller_assertion(
    token: str,
    *,
    signing_key: str | bytes,
    issuer: str,
    audience: str,
    clock: Clock | None = None,
    leeway_seconds: int = DEFAULT_LEEWAY_SECONDS,
    max_lifetime_seconds: int = DEFAULT_MAX_LIFETIME_SECONDS,
) -> CallerContext:
    """Verify an HS256 caller assertion and build the CallerContext from its claims only."""
    key = _key_bytes(signing_key)
    parts = token.strip().split(".")
    if len(parts) != 3:
        raise CallerAssertionError("assertion must have three segments")
    head_segment, body_segment, signature_segment = parts

    header = _json_segment(head_segment, "header")
    # Pin the algorithm before touching the signature: rejects "none", RS256/HS256 key
    # confusion, and any other algorithm an attacker might put in the header.
    if header.get("alg") != ALGORITHM:
        raise CallerAssertionError(f"assertion alg must be {ALGORITHM}")
    if "crit" in header:
        raise CallerAssertionError("assertion header 'crit' is not supported")

    expected = _sign(f"{head_segment}.{body_segment}".encode("ascii"), key)
    if not hmac.compare_digest(expected, _b64url_decode(signature_segment)):
        raise CallerAssertionError("assertion signature is invalid")

    claims = _json_segment(body_segment, "payload")
    missing = [name for name in REQUIRED_CLAIMS if name not in claims]
    if missing:
        raise CallerAssertionError(f"assertion missing required claims: {', '.join(missing)}")

    if claims["iss"] != issuer:
        raise CallerAssertionError("assertion issuer is not trusted")
    audiences = claims["aud"] if isinstance(claims["aud"], list) else [claims["aud"]]
    if audience not in audiences:
        raise CallerAssertionError("assertion audience does not match this service")

    now = (clock or SystemClock()).now()
    exp = _numeric_date(claims, "exp")
    if now.timestamp() > exp + leeway_seconds:
        raise CallerAssertionError("assertion has expired")
    if "nbf" in claims and now.timestamp() < _numeric_date(claims, "nbf") - leeway_seconds:
        raise CallerAssertionError("assertion is not valid yet")
    if "iat" in claims:
        iat = _numeric_date(claims, "iat")
        if iat > now.timestamp() + leeway_seconds:
            raise CallerAssertionError("assertion was issued in the future")
        if exp - iat > max_lifetime_seconds:
            raise CallerAssertionError("assertion lifetime exceeds the allowed maximum")

    return _caller_from_claims(claims)


def _numeric_date(claims: dict[str, Any], name: str) -> float:
    value = claims[name]
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise CallerAssertionError(f"assertion claim {name} must be a NumericDate")
    return float(value)


def _string_list(value: object, name: str) -> tuple[str, ...]:
    if isinstance(value, str):
        items = [part for part in value.replace(",", " ").split() if part]
    elif isinstance(value, list) and all(isinstance(item, str) for item in value):
        items = [item.strip() for item in value if item.strip()]
    else:
        raise CallerAssertionError(f"assertion claim {name} must be a list of strings")
    return tuple(items)


def _caller_from_claims(claims: dict[str, Any]) -> CallerContext:
    try:
        role = Role(claims["role"])
    except ValueError as exc:
        raise CallerAssertionError("assertion role is not recognised") from exc
    services = _string_list(claims["allowed_services"], "allowed_services")
    if not services:
        raise CallerAssertionError("assertion allowed_services must not be empty")
    raw_scopes = claims.get("scopes", claims.get("scope"))
    scopes = _string_list(raw_scopes, "scopes") if raw_scopes is not None else tuple(sorted(ROLE_SCOPES[role]))
    try:
        return CallerContext(
            user_id=str(claims["sub"]),
            tenant_id=str(claims["tenant_id"]),
            role=role,
            scopes=scopes,
            allowed_services=services,
            session_id=str(claims["sid"]),
        )
    except ValidationError as exc:
        raise CallerAssertionError(f"assertion claims are invalid: {exc.errors()[0]['msg']}") from exc
