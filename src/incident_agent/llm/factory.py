"""Select the configured LLM provider. Simulated is the default and needs no API keys."""

from __future__ import annotations

from incident_agent.config import Settings, load_settings
from incident_agent.llm.anthropic_provider import AnthropicProvider
from incident_agent.llm.openai_compat import OpenAICompatProvider
from incident_agent.llm.protocol import LLMProvider
from incident_agent.llm.simulated import SimulatedLLMProvider


def build_provider(settings: Settings | None = None, *, gullible: bool = False) -> LLMProvider:
    cfg = settings or load_settings()
    name = cfg.llm_provider.lower()
    if name in {"simulated", "mock", "deterministic"}:
        return SimulatedLLMProvider(gullible=gullible)
    if name in {"openai", "openai-compatible"}:
        if not cfg.openai_api_key:
            raise RuntimeError("OPENAI_API_KEY is required for the OpenAI-compatible provider")
        return OpenAICompatProvider(
            api_key=cfg.openai_api_key,
            base_url=cfg.openai_base_url,
            model=cfg.openai_model,
        )
    if name == "anthropic":
        if not cfg.anthropic_api_key:
            raise RuntimeError("ANTHROPIC_API_KEY is required for the Anthropic provider")
        return AnthropicProvider(api_key=cfg.anthropic_api_key, model=cfg.anthropic_model)
    raise RuntimeError(f"unknown LLM provider {cfg.llm_provider!r}")
