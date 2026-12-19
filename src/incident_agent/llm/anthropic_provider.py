"""Optional Anthropic adapter. Unused unless INCIDENT_AGENT_LLM_PROVIDER=anthropic."""

from __future__ import annotations

from typing import Any

import httpx

from incident_agent.models import IncidentDiagnosis, LLMMessage, LLMResponse, LLMUsage, ToolCallRequest


class AnthropicProvider:
    def __init__(self, *, api_key: str, model: str, timeout: float = 30.0) -> None:
        self.api_key = api_key
        self.model = model
        self.timeout = timeout

    def complete(
        self,
        messages: list[LLMMessage],
        tools: list[dict[str, Any]] | None = None,
    ) -> LLMResponse:
        system = "\n".join(message.content for message in messages if message.role == "system")
        converted = [
            {"role": message.role if message.role != "tool" else "user", "content": message.content}
            for message in messages
            if message.role != "system"
        ]
        payload: dict[str, Any] = {
            "model": self.model,
            "max_tokens": 1024,
            "system": system,
            "messages": converted,
        }
        if tools:
            payload["tools"] = [
                {
                    "name": tool["name"],
                    "input_schema": tool["parameters"],
                }
                for tool in tools
            ]
        headers = {
            "x-api-key": self.api_key,
            "anthropic-version": "2023-06-01",
            "content-type": "application/json",
        }
        with httpx.Client(timeout=self.timeout) as client:
            response = client.post("https://api.anthropic.com/v1/messages", headers=headers, json=payload)
            response.raise_for_status()
            body = response.json()
        tool_calls: list[ToolCallRequest] = []
        texts: list[str] = []
        for block in body.get("content") or []:
            if block.get("type") == "text":
                texts.append(str(block.get("text") or ""))
            if block.get("type") == "tool_use":
                tool_calls.append(ToolCallRequest(tool_name=block["name"], arguments=block.get("input") or {}))
        content = "\n".join(texts)
        diagnosis = _maybe_diagnosis(content)
        usage_raw = body.get("usage") or {}
        input_tokens = int(usage_raw.get("input_tokens") or 0)
        output_tokens = int(usage_raw.get("output_tokens") or 0)
        return LLMResponse(
            content=content,
            tool_calls=tool_calls,
            diagnosis=diagnosis,
            usage=LLMUsage(
                input_tokens=input_tokens,
                output_tokens=output_tokens,
                estimated_cost_usd=round(input_tokens * 0.0000008 + output_tokens * 0.000004, 8),
            ),
        )


def _maybe_diagnosis(content: str) -> IncidentDiagnosis | None:
    try:
        return IncidentDiagnosis.model_validate_json(content)
    except Exception:
        return None
