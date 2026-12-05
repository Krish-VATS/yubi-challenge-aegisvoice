"""Fail-closed runtime configuration for AegisVoice."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings loaded from environment variables with fail-closed defaults."""

    model_config = SettingsConfigDict(
        env_prefix="AEGIS_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = Field(default="AegisVoice", min_length=1, max_length=64)
    environment: Literal["local", "ci", "production"] = "local"
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = "INFO"

    policy_path: Path = Field(default=Path("policies/wealth_voice_v1.yaml"))
    database_url: str = Field(default="sqlite:///./aegisvoice.db", min_length=1)

    fail_closed: bool = True
    max_payload_chars: int = Field(default=10_000, ge=1, le=100_000)
    max_turns_per_call: int = Field(default=200, ge=1, le=2000)

    # External LLM Judge is strictly opt-in, disabled by default, capped, and circuit-broken.
    enable_external_llm_judge: bool = False
    external_llm_daily_cap: int = Field(default=0, ge=0, le=100_000)
    external_llm_timeout_seconds: float = Field(default=2.5, gt=0.0, le=30.0)
    external_llm_circuit_breaker_threshold: int = Field(default=3, ge=1, le=20)
    external_llm_api_key: SecretStr | None = None

    @field_validator("database_url")
    @classmethod
    def _validate_database_url(cls, value: str) -> str:
        stripped = value.strip()
        if not (stripped.startswith("sqlite:///") or stripped.startswith("postgresql")):
            raise ValueError("database_url must use sqlite:/// or postgresql scheme")
        return stripped

    @property
    def external_judge_ready(self) -> bool:
        """Return True only when external escalation is explicitly enabled and configured."""
        return (
            self.enable_external_llm_judge
            and self.external_llm_daily_cap > 0
            and self.external_llm_api_key is not None
            and bool(self.external_llm_api_key.get_secret_value().strip())
        )


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached runtime Settings instance."""
    return Settings()
