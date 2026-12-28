from __future__ import annotations

import json
from typing import Any

import httpx
import pytest

from incident_agent.llm.anthropic_provider import AnthropicProvider
from incident_agent.llm.http import LLMProviderError
from incident_agent.llm.openai_compat import OpenAICompatProvider
from incident_agent.models import LLMMessage, ToolCallRequest

TOOLS = [
    {
        "name": "query_service_logs",
        "parameters": {
            "type": "object",
            "properties": {"tenant_id": {"type": "string"}, "service": {"type": "string"}},
            "required": ["tenant_id", "service"],
        },
    }
]


def _json_body(request: httpx.Request) -> dict[str, Any]:
    payload = json.loads(request.content.decode())
    assert isinstance(payload, dict)
    return payload


def test_openai_multiturn_tool_call_round_trip() -> None:
    requests: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = _json_body(request)
        requests.append(body)
        if len(requests) == 1:
            return httpx.Response(
                200,
                json={
                    "choices": [
                        {
                            "message": {
                                "role": "assistant",
                                "content": None,
                                "tool_calls": [
                                    {
                                        "id": "call_logs_1",
                                        "type": "function",
                                        "function": {
                                            "name": "query_service_logs",
                                            "arguments": '{"tenant_id":"tenant-alpha","service":"checkout-api"}',
                                        },
                                    }
                                ],
                            }
                        }
                    ],
                    "usage": {"prompt_tokens": 11, "completion_tokens": 7},
                },
            )
        return httpx.Response(
            200,
            json={
                "choices": [{"message": {"role": "assistant", "content": "investigation complete"}}],
                "usage": {"prompt_tokens": 20, "completion_tokens": 4},
            },
        )

    provider = OpenAICompatProvider(
        api_key="test-key",
        base_url="https://example.test/v1",
        model="gpt-test",
        transport=httpx.MockTransport(handler),
    )
    first = provider.complete(
        [
            LLMMessage(role="system", content="investigate"),
            LLMMessage(role="user", content="checkout-api is failing"),
        ],
        tools=TOOLS,
    )
    assert first.tool_calls == [
        ToolCallRequest(
            id="call_logs_1",
            tool_name="query_service_logs",
            arguments={"tenant_id": "tenant-alpha", "service": "checkout-api"},
        )
    ]
    second = provider.complete(
        [
            LLMMessage(role="system", content="investigate"),
            LLMMessage(role="user", content="checkout-api is failing"),
            LLMMessage(role="assistant", content="", tool_calls=first.tool_calls),
            LLMMessage(
                role="tool",
                name="query_service_logs",
                content='TOOL_RESULT query_service_logs {"count": 1}',
                tool_call_id="call_logs_1",
            ),
        ],
        tools=TOOLS,
    )
    assert second.content == "investigation complete"
    assert requests[0]["model"] == "gpt-test"
    assert requests[0]["tool_choice"] == "auto"
    assert requests[0]["tools"][0]["function"]["name"] == "query_service_logs"
    follow_up = requests[1]["messages"]
    assert follow_up[2] == {
        "role": "assistant",
        "content": None,
        "tool_calls": [
            {
                "id": "call_logs_1",
                "type": "function",
                "function": {
                    "name": "query_service_logs",
                    "arguments": '{"tenant_id":"tenant-alpha","service":"checkout-api"}',
                },
            }
        ],
    }
    assert follow_up[3] == {
        "role": "tool",
        "tool_call_id": "call_logs_1",
        "content": 'TOOL_RESULT query_service_logs {"count": 1}',
    }


def test_openai_tool_message_requires_tool_call_id() -> None:
    provider = OpenAICompatProvider(
        api_key="test-key",
        base_url="https://example.test/v1",
        model="gpt-test",
        transport=httpx.MockTransport(lambda request: httpx.Response(500)),
    )
    with pytest.raises(LLMProviderError, match="tool_call_id"):
        provider.complete(
            [LLMMessage(role="tool", name="query_service_logs", content="missing id")],
        )


def test_anthropic_multiturn_tool_call_round_trip() -> None:
    requests: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = _json_body(request)
        requests.append(body)
        if len(requests) == 1:
            return httpx.Response(
                200,
                json={
                    "content": [
                        {"type": "text", "text": "checking logs"},
                        {
                            "type": "tool_use",
                            "id": "toolu_logs_1",
                            "name": "query_service_logs",
                            "input": {"tenant_id": "tenant-alpha", "service": "checkout-api"},
                        },
                    ],
                    "usage": {"input_tokens": 13, "output_tokens": 9},
                },
            )
        return httpx.Response(
            200,
            json={
                "content": [{"type": "text", "text": "investigation complete"}],
                "usage": {"input_tokens": 21, "output_tokens": 5},
            },
        )

    provider = AnthropicProvider(
        api_key="anth-key",
        model="claude-test",
        transport=httpx.MockTransport(handler),
        base_url="https://example.test/v1/messages",
    )
    first = provider.complete(
        [
            LLMMessage(role="system", content="investigate"),
            LLMMessage(role="user", content="checkout-api is failing"),
        ],
        tools=TOOLS,
    )
    assert first.tool_calls[0].id == "toolu_logs_1"
    second = provider.complete(
        [
            LLMMessage(role="system", content="investigate"),
            LLMMessage(role="user", content="checkout-api is failing"),
            LLMMessage(role="assistant", content="checking logs", tool_calls=first.tool_calls),
            LLMMessage(
                role="tool",
                name="query_service_logs",
                content='TOOL_RESULT query_service_logs {"count": 1}',
                tool_call_id="toolu_logs_1",
            ),
        ],
        tools=TOOLS,
    )
    assert second.content == "investigation complete"
    assert requests[0]["system"] == "investigate"
    assert requests[0]["tools"][0]["name"] == "query_service_logs"
    follow_up = requests[1]["messages"]
    assert follow_up[0] == {"role": "user", "content": "checkout-api is failing"}
    assert follow_up[1] == {
        "role": "assistant",
        "content": [
            {"type": "text", "text": "checking logs"},
            {
                "type": "tool_use",
                "id": "toolu_logs_1",
                "name": "query_service_logs",
                "input": {"tenant_id": "tenant-alpha", "service": "checkout-api"},
            },
        ],
    }
    assert follow_up[2] == {
        "role": "user",
        "content": [
            {
                "type": "tool_result",
                "tool_use_id": "toolu_logs_1",
                "content": 'TOOL_RESULT query_service_logs {"count": 1}',
            }
        ],
    }
    assert all(message["role"] != "tool" for message in follow_up)


def test_openai_retries_transient_http_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("incident_agent.llm.http.time.sleep", lambda _seconds: None)
    attempts = {"count": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        del request
        attempts["count"] += 1
        if attempts["count"] == 1:
            return httpx.Response(503, json={"error": "unavailable"})
        return httpx.Response(
            200,
            json={
                "choices": [{"message": {"role": "assistant", "content": "ok"}}],
                "usage": {"prompt_tokens": 1, "completion_tokens": 1},
            },
        )

    provider = OpenAICompatProvider(
        api_key="test-key",
        base_url="https://example.test/v1",
        model="gpt-test",
        transport=httpx.MockTransport(handler),
    )
    response = provider.complete([LLMMessage(role="user", content="ping")])
    assert response.content == "ok"
    assert attempts["count"] == 2
