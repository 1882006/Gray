import secrets
from functools import lru_cache
from typing import List
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings loaded from environment variables or .env file."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    APP_NAME: str = "GRAY"
    APP_TAGLINE: str = "See Beyond the Surface."
    APP_VERSION: str = "1.0.0"
    APP_ENV: str = "development"
    DEBUG: bool = False
    API_V1_PREFIX: str = "/api/v1"

    # Database: PostgreSQL in production/Docker, SQLite supported for local dev/testing
    DATABASE_URL: str = "sqlite:///./gray.db"

    # JWT Configuration (ephemeral key generated if omitted in dev; set explicitly in production)
    JWT_SECRET_KEY: str = Field(default_factory=lambda: secrets.token_urlsafe(48))
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60
    REFRESH_TOKEN_EXPIRE_DAYS: int = 7

    # CORS
    CORS_ORIGINS: str = "http://localhost:5173,http://localhost:3000,http://127.0.0.1:5173"

    # Background Task Execution
    USE_CELERY: bool = False
    CELERY_BROKER_URL: str = "redis://localhost:6379/0"
    CELERY_RESULT_BACKEND: str = "redis://localhost:6379/1"

    # Safe Scanning Defaults
    DEFAULT_RATE_LIMIT_RPS: float = 5.0
    DEFAULT_REQUEST_TIMEOUT_SEC: float = 8.0
    SCANNER_USER_AGENT: str = "GRAY-Authorized-Assessment/1.0"
    ALLOW_PRIVATE_NETWORK_SCANS: bool = False
    MAX_SCAN_CONCURRENCY: int = 4

    # Optional External Integrations (never hardcoded)
    NVD_API_KEY: str = ""
    ZAP_API_URL: str = ""
    ZAP_API_KEY: str = ""
    NMAP_BINARY_PATH: str = ""

    # Optional initial seed users from environment
    INITIAL_ADMIN_EMAIL: str = ""
    INITIAL_ADMIN_PASSWORD: str = ""
    INITIAL_ANALYST_EMAIL: str = ""
    INITIAL_ANALYST_PASSWORD: str = ""

    @property
    def cors_origin_list(self) -> List[str]:
        return [origin.strip() for origin in self.CORS_ORIGINS.split(",") if origin.strip()]


@lru_cache
def get_settings() -> Settings:
    return Settings()
