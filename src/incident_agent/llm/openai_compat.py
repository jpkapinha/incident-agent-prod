"""Optional OpenAI-compatible adapter. Unused unless INCIDENT_AGENT_LLM_PROVIDER=openai."""

from __future__ import annotations

import json
from typing import Any

import httpx

from incident_agent.models import IncidentDiagnosis, LLMMessage, LLMResponse, LLMUsage, ToolCallRequest


class OpenAICompatProvider:
    def __init__(self, *, api_key: str, base_url: str, model: str, timeout: float = 30.0) -> None:
        self.api_key = api_key
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.timeout = timeout

    def complete(
        self,
        messages: list[LLMMessage],
        tools: list[dict[str, Any]] | None = None,
    ) -> LLMResponse:
        payload: dict[str, Any] = {
            "model": self.model,
            "messages": [message.model_dump(exclude_none=True) for message in messages],
        }
        if tools:
            payload["tools"] = [
                {"type": "function", "function": {"name": tool["name"], "parameters": tool["parameters"]}}
                for tool in tools
            ]
        headers = {"Authorization": f"Bearer {self.api_key}", "Content-Type": "application/json"}
        with httpx.Client(timeout=self.timeout) as client:
            response = client.post(f"{self.base_url}/chat/completions", headers=headers, json=payload)
            response.raise_for_status()
            body = response.json()
        choice = body["choices"][0]["message"]
        tool_calls: list[ToolCallRequest] = []
        for call in choice.get("tool_calls") or []:
            function = call.get("function", {})
            arguments = function.get("arguments") or "{}"
            parsed = json.loads(arguments) if isinstance(arguments, str) else arguments
            tool_calls.append(ToolCallRequest(tool_name=function["name"], arguments=parsed))
        content = choice.get("content") or ""
        diagnosis = _maybe_diagnosis(content)
        usage_raw = body.get("usage") or {}
        input_tokens = int(usage_raw.get("prompt_tokens") or 0)
        output_tokens = int(usage_raw.get("completion_tokens") or 0)
        return LLMResponse(
            content=content,
            tool_calls=tool_calls,
            diagnosis=diagnosis,
            usage=LLMUsage(
                input_tokens=input_tokens,
                output_tokens=output_tokens,
                estimated_cost_usd=round(input_tokens * 0.00000015 + output_tokens * 0.0000006, 8),
            ),
        )


def _maybe_diagnosis(content: str) -> IncidentDiagnosis | None:
    try:
        return IncidentDiagnosis.model_validate_json(content)
    except Exception:
        return None
