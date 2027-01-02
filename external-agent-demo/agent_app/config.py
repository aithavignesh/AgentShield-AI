"""Environment-driven settings for the standalone external agent demo."""

from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict


class DemoSettings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=(".env", str(Path(__file__).resolve().parent.parent / ".env")),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    AGENTSHIELD_BASE_URL: str = "http://localhost:8000"
    AGENTSHIELD_FRONTEND_URL: str = "http://localhost:3000"
    AGENTSHIELD_API_KEY: str = ""
    AGENTSHIELD_AGENT_ID: str = ""
    AGENTSHIELD_AGENT_NAME: str = "External Productivity LangGraph Agent"
    DEMO_HOST: str = "127.0.0.1"
    DEMO_PORT: int = 8010
    AGENTSHIELD_TIMEOUT_SECONDS: float = 15.0


@lru_cache
def get_demo_settings() -> DemoSettings:
    return DemoSettings()
