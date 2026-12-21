"""Application settings loaded from environment variables and .env files."""

from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=("../.env", ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "ARMAR"
    app_env: str = "development"
    database_url: str = "sqlite:///./armar.db"
    cors_origins: list[str] = ["http://localhost:3000", "http://127.0.0.1:3000"]
    openai_api_key: str | None = None
    llm_model: str = "gpt-4o-mini"
    approval_threshold: int = 80

    # Shared secret between the decoy service and this API. Change it in .env.
    armar_decoy_key: str = "armar-local-decoy-key"
    # Live decoy events from the same source IP join one incident within this window.
    decoy_event_window_minutes: int = 15
    # A decoy trap is "armed" when its last heartbeat is younger than this.
    decoy_heartbeat_ttl_seconds: int = 30


@lru_cache
def get_settings() -> Settings:
    return Settings()
