"""Core application configuration loaded from environment variables."""

from functools import lru_cache
from typing import List

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Typed application configuration with safe defaults for local development."""

    model_config = SettingsConfigDict(
        env_file=(".env", "../.env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    APP_NAME: str = "AgentShield AI"
    APP_ENV: str = "development"
    DEBUG: bool = False
    ALLOW_DEMO_SEED_IN_PRODUCTION: bool = False
    SECRET_KEY: str = "dev-agentshield-secret-key-please-override-in-production-env"
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 120
    CORS_ORIGINS: str = (
        "http://localhost:3000,"
        "http://127.0.0.1:3000,"
        "http://localhost:3001,"
        "http://127.0.0.1:3001,"
        "http://localhost:3005,"
        "http://127.0.0.1:3005"
    )
    CORS_ORIGIN_REGEX: str = (
        r"^https?://(localhost|127\.0\.0\.1|192\.168\.\d{1,3}\.\d{1,3}|10\.\d{1,3}\.\d{1,3}\.\d{1,3})(:\d+)?$"
    )

    # Database
    DATABASE_URL: str = "sqlite:///./agentshield.db"

    # LLM Provider
    LLM_PROVIDER: str = "local_deterministic"  # local_deterministic | ollama | openai_compatible
    LLM_MODEL: str = "llama3.2"
    LLM_BASE_URL: str = "http://localhost:11434/v1"
    LLM_API_KEY: str = ""
    LLM_TIMEOUT_SECONDS: int = 20

    # Semantic similarity / embeddings & AI Threat Detection mode
    AI_THREAT_DETECTION_ENABLED: bool = True
    ENABLE_SENTENCE_TRANSFORMERS: bool = False
    EMBEDDING_MODEL: str = "all-MiniLM-L6-v2"

    # Security Gateway Controls
    GATEWAY_FAIL_CLOSED: bool = True
    RATE_LIMIT_PER_MINUTE: int = 120
    REDIS_URL: str = ""
    MAX_UPLOAD_SIZE_BYTES: int = 5 * 1024 * 1024  # 5 MB
    REPLAY_WINDOW_SECONDS: int = 300
    APPROVAL_TTL_MINUTES: int = 60
    EXECUTION_TOKEN_TTL_SECONDS: int = 60
    DEFAULT_AGENT_RATE_LIMIT_PER_MIN: int = 60
    DEFAULT_AGENT_DAILY_BUDGET: int = 500
    DEFAULT_AGENT_SPEND_LIMIT_USD: float = 100.0
    DEFAULT_AGENT_KEY_TTL_DAYS: int = 90
    AGENT_TOKEN_TTL_SECONDS: int = 300
    MAX_AGENT_AUTH_FAILURES: int = 10

    # User Session & Identity Hardening
    REFRESH_TOKEN_EXPIRE_DAYS: int = 7
    MAX_FAILED_LOGIN_ATTEMPTS: int = 5
    LOGIN_LOCKOUT_MINUTES: int = 15
    REAUTH_MAX_AGE_SECONDS: int = 900
    PASSWORD_RESET_TTL_MINUTES: int = 15

    # Notification & Real-World Connector Credentials (Optional)
    INTEGRATION_ENCRYPTION_KEY: str = ""
    GOOGLE_CLIENT_ID: str = ""
    GOOGLE_CLIENT_SECRET: str = ""
    GOOGLE_REDIRECT_URI: str = "http://localhost:8000/api/v2/connectors/google/callback"
    GITHUB_TOKEN: str = ""
    SLACK_WEBHOOK_URL: str = ""
    TEAMS_WEBHOOK_URL: str = ""
    SMTP_HOST: str = ""
    SMTP_PORT: int = 587
    SMTP_USER: str = ""
    SMTP_PASSWORD: str = ""
    SMTP_FROM_EMAIL: str = "security@agentshield.local"

    # Frontend
    NEXT_PUBLIC_API_URL: str = "http://localhost:8000"
    FRONTEND_DASHBOARD_URL: str = "http://localhost:3000"

    @property
    def cors_origin_list(self) -> List[str]:
        origins = []
        for raw in self.CORS_ORIGINS.split(","):
            cleaned = raw.strip().rstrip("/")
            # Never allow wildcard '*' when allow_credentials=True
            if cleaned and cleaned != "*":
                origins.append(cleaned)
        return origins

    @property
    def normalized_database_url(self) -> str:
        import importlib.util

        url = self.DATABASE_URL.strip()
        if url.startswith("postgres://") or url.startswith("postgresql://"):
            prefix = "postgres://" if url.startswith("postgres://") else "postgresql://"
            driver = "psycopg" if importlib.util.find_spec("psycopg") else "psycopg2"
            return f"postgresql+{driver}://" + url[len(prefix):]
        return url

    @property
    def active_cors_origin_regex(self) -> str | None:
        if self.APP_ENV.lower() == "production" and "localhost" in self.CORS_ORIGIN_REGEX:
            return None
        val = self.CORS_ORIGIN_REGEX.strip()
        return val or None

    @property
    def is_sqlite(self) -> bool:
        return self.normalized_database_url.startswith("sqlite")

    def validate_production_security(self) -> None:
        """Fail closed at startup if insecure development defaults remain enabled in production."""
        if self.APP_ENV.lower() == "production":
            if (
                not self.SECRET_KEY
                or "dev-agentshield" in self.SECRET_KEY
                or len(self.SECRET_KEY) < 32
            ):
                raise RuntimeError(
                    "Insecure SECRET_KEY configured for APP_ENV=production. Provide a >=32-char random secret."
                )


@lru_cache
def get_settings() -> Settings:
    """Return cached Settings instance."""
    return Settings()
