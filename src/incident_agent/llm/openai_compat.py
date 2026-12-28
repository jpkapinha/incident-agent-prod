"""Optional OpenAI-compatible adapter. Unused unless INCIDENT_AGENT_LLM_PROVIDER=openai."""

from __future__ import annotations

import json
from typing import Any

import httpx

from incident_agent.llm.http import LLMProviderError, post_json
from incident_agent.models import IncidentDiagnosis, LLMMessage, LLMResponse, LLMUsage, ToolCallRequest


class OpenAICompatProvider:
    def __init__(
        self,
        *,
        api_key: str,
        base_url: str,
        model: str,
        timeout: float = 30.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.api_key = api_key
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.timeout = timeout
        self.transport = transport

    def complete(
        self,
        messages: list[LLMMessage],
        tools: list[dict[str, Any]] | None = None,
    ) -> LLMResponse:
        payload: dict[str, Any] = {
            "model": self.model,
            "messages": [_openai_message(message) for message in messages],
        }
        if tools:
            payload["tools"] = [
                {
                    "type": "function",
                    "function": {
                        "name": tool["name"],
                        "description": tool.get("description") or f"Incident tool {tool['name']}",
                        "parameters": tool["parameters"],
                    },
                }
                for tool in tools
            ]
            payload["tool_choice"] = "auto"
        headers = {"Authorization": f"Bearer {self.api_key}", "Content-Type": "application/json"}
        body = post_json(
            f"{self.base_url}/chat/completions",
            headers=headers,
            payload=payload,
            timeout=self.timeout,
            transport=self.transport,
        )
        try:
            choice = body["choices"][0]["message"]
        except (KeyError, IndexError, TypeError) as exc:
            raise LLMProviderError("OpenAI-compatible response missing choices[0].message") from exc
        tool_calls: list[ToolCallRequest] = []
        for call in choice.get("tool_calls") or []:
            function = call.get("function", {})
            arguments = function.get("arguments") or "{}"
            parsed = json.loads(arguments) if isinstance(arguments, str) else arguments
            if not isinstance(parsed, dict):
                raise LLMProviderError("OpenAI tool call arguments must decode to an object")
            tool_calls.append(
                ToolCallRequest(
                    id=str(call.get("id") or "") or None,
                    tool_name=function["name"],
                    arguments=parsed,
                )
            )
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


def _openai_message(message: LLMMessage) -> dict[str, Any]:
    if message.role == "assistant" and message.tool_calls:
        payload: dict[str, Any] = {
            "role": "assistant",
            "content": message.content or None,
            "tool_calls": [
                {
                    "id": call.id or f"call_{index}",
                    "type": "function",
                    "function": {
                        "name": call.tool_name,
                        "arguments": json.dumps(call.arguments, separators=(",", ":")),
                    },
                }
                for index, call in enumerate(message.tool_calls)
            ],
        }
        return payload
    if message.role == "tool":
        if not message.tool_call_id:
            raise LLMProviderError("OpenAI tool messages require tool_call_id")
        return {
            "role": "tool",
            "tool_call_id": message.tool_call_id,
            "content": message.content,
        }
    payload = {"role": message.role, "content": message.content}
    if message.name:
        payload["name"] = message.name
    return payload


def _maybe_diagnosis(content: str) -> IncidentDiagnosis | None:
    try:
        return IncidentDiagnosis.model_validate_json(content)
    except Exception:
        return None
