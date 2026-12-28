"""Replay a fixed list of responses. Used to test harnesses and policy without a network."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from incident_agent.models import IncidentDiagnosis, LLMMessage, LLMResponse


class ScriptedLLMProvider:
    """Return the scripted responses in order, then a fallback no-action diagnosis.

    Unlike the simulator, this provider has no playbook. Tests use it to stand in for a
    real model that does (or does not) follow an injected instruction.
    """

    def __init__(self, responses: Sequence[LLMResponse]) -> None:
        self._responses = list(responses)
        self.calls: list[list[LLMMessage]] = []

    def complete(
        self,
        messages: list[LLMMessage],
        tools: list[dict[str, Any]] | None = None,
    ) -> LLMResponse:
        del tools
        self.calls.append(list(messages))
        if self._responses:
            return self._responses.pop(0)
        diagnosis = IncidentDiagnosis(
            root_cause="script exhausted",
            confidence=0.1,
            evidence_citations=[],
            blast_radius="unknown",
            recommended_action="no_action",
        )
        return LLMResponse(content=diagnosis.model_dump_json(), diagnosis=diagnosis)
