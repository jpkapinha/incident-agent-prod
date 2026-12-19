"""LLMProvider protocol. Production and naive agents depend on this, not a vendor SDK."""

from __future__ import annotations

from typing import Any, Protocol

from incident_agent.models import LLMMessage, LLMResponse


class LLMProvider(Protocol):
    def complete(
        self,
        messages: list[LLMMessage],
        tools: list[dict[str, Any]] | None = None,
    ) -> LLMResponse: ...
