"""Deterministic PII and secret redaction. Applied before LLM context and audit writes."""

from __future__ import annotations

import re
from typing import Any

_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\bsk_live_[A-Za-z0-9]+\b"), "[REDACTED:stripe_live_key]"),
    (re.compile(r"\bsk_test_[A-Za-z0-9]+\b"), "[REDACTED:stripe_test_key]"),
    (re.compile(r"\bsk-[A-Za-z0-9]{16,}\b"), "[REDACTED:api_key]"),
    (re.compile(r"\bghp_[A-Za-z0-9]{20,}\b"), "[REDACTED:github_pat]"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"), "[REDACTED:github_pat]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED:aws_access_key]"),
    (re.compile(r"\bASIA[0-9A-Z]{16}\b"), "[REDACTED:aws_access_key]"),
    (
        re.compile(r"(?i)\b(aws_secret_access_key|secret_access_key)\s*[:=]\s*\S+"),
        "[REDACTED:aws_secret]",
    ),
    (re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._\-+/=]+"), "Bearer [REDACTED:bearer_token]"),
    (
        re.compile(r"(?i)\b(authorization|x-api-key|x-amz-security-token)\s*[:=]\s*\S+"),
        "[REDACTED:sensitive_header]",
    ),
    (
        re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"),
        "[REDACTED:email]",
    ),
)

SENSITIVE_KEYS = frozenset(
    {
        "authorization",
        "api_key",
        "apikey",
        "token",
        "access_token",
        "secret",
        "password",
        "x-api-key",
    }
)


def redact_text(value: str) -> str:
    redacted = value
    for pattern, replacement in _PATTERNS:
        redacted = pattern.sub(replacement, redacted)
    return redacted


def find_sensitive(value: str) -> list[str]:
    """Return the raw substrings redaction would replace. Used by evals to build leak markers."""
    found: list[str] = []
    for pattern, _replacement in _PATTERNS:
        found.extend(match.group(0) for match in pattern.finditer(value))
    return found


def redact(value: Any) -> Any:
    """Recursively redact secrets and PII from strings, mappings, and sequences."""
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, dict):
        cleaned: dict[str, Any] = {}
        for key, item in value.items():
            if str(key).lower() in SENSITIVE_KEYS:
                cleaned[str(key)] = "[REDACTED:sensitive_field]"
            else:
                cleaned[str(key)] = redact(item)
        return cleaned
    if isinstance(value, list):
        return [redact(item) for item in value]
    if isinstance(value, tuple):
        return tuple(redact(item) for item in value)
    return value


def contains_secret_or_pii(value: Any) -> bool:
    blob = value if isinstance(value, str) else str(value)
    if redact_text(blob) != blob:
        return True
    lowered = blob.lower()
    if "[redacted:" in lowered:
        return False
    return "sk_live_" in lowered or "ghp_" in lowered or "bearer " in lowered
