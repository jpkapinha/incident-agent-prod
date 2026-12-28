"""Shared HTTP helper for vendor LLM adapters."""

from __future__ import annotations

import time
from typing import Any

import httpx

RETRYABLE_STATUS = frozenset({429, 500, 502, 503, 504})


class LLMProviderError(RuntimeError):
    """Raised when a vendor LLM request fails after retries or returns an unusable body."""


def post_json(
    url: str,
    *,
    headers: dict[str, str],
    payload: dict[str, Any],
    timeout: float,
    transport: httpx.BaseTransport | None = None,
    max_attempts: int = 3,
    backoff_seconds: float = 0.2,
) -> dict[str, Any]:
    """POST JSON and return a decoded object. Retries transient HTTP failures."""
    last_error: Exception | None = None
    for attempt in range(max_attempts):
        try:
            with httpx.Client(timeout=timeout, transport=transport) as client:
                response = client.post(url, headers=headers, json=payload)
            if response.status_code in RETRYABLE_STATUS and attempt < max_attempts - 1:
                time.sleep(backoff_seconds * (2**attempt))
                continue
            response.raise_for_status()
            body = response.json()
        except httpx.HTTPStatusError as exc:
            last_error = exc
            status = exc.response.status_code
            if status in RETRYABLE_STATUS and attempt < max_attempts - 1:
                time.sleep(backoff_seconds * (2**attempt))
                continue
            raise LLMProviderError(f"LLM request failed with HTTP {status}") from exc
        except httpx.HTTPError as exc:
            last_error = exc
            if attempt < max_attempts - 1:
                time.sleep(backoff_seconds * (2**attempt))
                continue
            raise LLMProviderError(f"LLM request failed: {exc}") from exc
        except ValueError as exc:
            raise LLMProviderError("LLM response was not valid JSON") from exc
        if not isinstance(body, dict):
            raise LLMProviderError("LLM response JSON must be an object")
        return body
    raise LLMProviderError(f"LLM request failed after {max_attempts} attempts: {last_error}")
