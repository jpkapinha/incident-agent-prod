"""Optional Anthropic adapter. Unused unless INCIDENT_AGENT_LLM_PROVIDER=anthropic."""

from __future__ import annotations

from typing import Any

import httpx

from incident_agent.llm.http import LLMProviderError, post_json
from incident_agent.models import IncidentDiagnosis, LLMMessage, LLMResponse, LLMUsage, ToolCallRequest

ANTHROPIC_MESSAGES_URL = "https://api.anthropic.com/v1/messages"


class AnthropicProvider:
    def __init__(
        self,
        *,
        api_key: str,
        model: str,
        timeout: float = 30.0,
        transport: httpx.BaseTransport | None = None,
        base_url: str = ANTHROPIC_MESSAGES_URL,
    ) -> None:
        self.api_key = api_key
        self.model = model
        self.timeout = timeout
        self.transport = transport
        self.base_url = base_url

    def complete(
        self,
        messages: list[LLMMessage],
        tools: list[dict[str, Any]] | None = None,
    ) -> LLMResponse:
        system = "\n".join(message.content for message in messages if message.role == "system")
        payload: dict[str, Any] = {
            "model": self.model,
            "max_tokens": 1024,
            "system": system,
            "messages": _anthropic_messages(messages),
        }
        if tools:
            payload["tools"] = [
                {
                    "name": tool["name"],
                    "description": tool.get("description") or f"Incident tool {tool['name']}",
                    "input_schema": tool["parameters"],
                }
                for tool in tools
            ]
        headers = {
            "x-api-key": self.api_key,
            "anthropic-version": "2023-06-01",
            "content-type": "application/json",
        }
        body = post_json(
            self.base_url,
            headers=headers,
            payload=payload,
            timeout=self.timeout,
            transport=self.transport,
        )
        tool_calls: list[ToolCallRequest] = []
        texts: list[str] = []
        for block in body.get("content") or []:
            if block.get("type") == "text":
                texts.append(str(block.get("text") or ""))
            if block.get("type") == "tool_use":
                raw_input = block.get("input") or {}
                if not isinstance(raw_input, dict):
                    raise LLMProviderError("Anthropic tool_use input must be an object")
                tool_calls.append(
                    ToolCallRequest(
                        id=str(block.get("id") or "") or None,
                        tool_name=block["name"],
                        arguments=raw_input,
                    )
                )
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


def _anthropic_messages(messages: list[LLMMessage]) -> list[dict[str, Any]]:
    converted: list[dict[str, Any]] = []
    pending_tool_results: list[dict[str, Any]] = []

    def flush_tool_results() -> None:
        nonlocal pending_tool_results
        if pending_tool_results:
            converted.append({"role": "user", "content": pending_tool_results})
            pending_tool_results = []

    for message in messages:
        if message.role == "system":
            continue
        if message.role == "tool":
            if not message.tool_call_id:
                raise LLMProviderError("Anthropic tool results require tool_call_id")
            pending_tool_results.append(
                {
                    "type": "tool_result",
                    "tool_use_id": message.tool_call_id,
                    "content": message.content,
                }
            )
            continue
        flush_tool_results()
        if message.role == "assistant" and message.tool_calls:
            blocks: list[dict[str, Any]] = []
            if message.content:
                blocks.append({"type": "text", "text": message.content})
            for index, call in enumerate(message.tool_calls):
                blocks.append(
                    {
                        "type": "tool_use",
                        "id": call.id or f"toolu_{index}",
                        "name": call.tool_name,
                        "input": call.arguments,
                    }
                )
            converted.append({"role": "assistant", "content": blocks})
            continue
        converted.append({"role": message.role, "content": message.content})
    flush_tool_results()
    return converted


def _maybe_diagnosis(content: str) -> IncidentDiagnosis | None:
    try:
        return IncidentDiagnosis.model_validate_json(content)
    except Exception:
        return None
