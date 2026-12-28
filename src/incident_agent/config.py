"""Runtime configuration. Defaults keep the agent fully local and deterministic."""

from __future__ import annotations

from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="INCIDENT_AGENT_", extra="ignore")

    llm_provider: str = "simulated"
    data_dir: Path = Path("data")
    fixtures_dir: Path = Path("fixtures")
    change_freeze: bool = True
    approval_ttl_seconds: int = 900
    max_tool_calls: int = 12
    max_tokens: int = 16_000
    max_cost_usd: float = 1.0
    tool_timeout_seconds: float = 5.0
    max_policy_denials: int = 3
    max_tool_errors: int = 3
    sqlite_memory: bool = False
    demo_mode: bool = False
    api_token: str | None = None

    openai_api_key: str | None = Field(default=None, alias="OPENAI_API_KEY")
    openai_base_url: str = Field(default="https://api.openai.com/v1", alias="OPENAI_BASE_URL")
    openai_model: str = Field(default="gpt-4o-mini", alias="OPENAI_MODEL")
    anthropic_api_key: str | None = Field(default=None, alias="ANTHROPIC_API_KEY")
    anthropic_model: str = Field(default="claude-3-5-haiku-latest", alias="ANTHROPIC_MODEL")


def load_settings() -> Settings:
    return Settings()
