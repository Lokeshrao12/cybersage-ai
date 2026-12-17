"""Application settings loaded from environment variables."""

from __future__ import annotations

import secrets
from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

_BACKEND_DIR = Path(__file__).resolve().parents[2]
_REPO_ROOT = _BACKEND_DIR.parent


class Settings(BaseSettings):
    """Typed runtime configuration for CyberSage AI."""

    model_config = SettingsConfigDict(
        env_file=(str(_REPO_ROOT / ".env"), str(_BACKEND_DIR / ".env")),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    APP_NAME: str = "CyberSage AI"
    APP_VERSION: str = "1.0.0"
    APP_ENV: Literal["development", "staging", "production", "test"] = "development"
    DEBUG: bool = False

    SECRET_KEY: str = Field(default_factory=lambda: secrets.token_urlsafe(48))
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 480
    ALLOWED_ORIGINS: str = "http://localhost:5173,http://127.0.0.1:5173,http://localhost:3000"

    READ_ONLY_INVESTIGATION_MODE: bool = True

    DATABASE_URL: str = f"sqlite:///{(_BACKEND_DIR / 'cybersage_dev.db').as_posix()}"
    REDIS_URL: str = "redis://localhost:6379/0"

    # Hindsight Persistent Memory configuration
    MEMORY_MODE: Literal["hindsight", "test_mock"] = "hindsight"
    HINDSIGHT_BASE_URL: str = "http://localhost:8888"
    HINDSIGHT_API_KEY: str = ""
    HINDSIGHT_BANK_PREFIX: str = "cybersage"
    HINDSIGHT_TIMEOUT_SECONDS: float = 30.0
    # Optional file path used ONLY when MEMORY_MODE=test_mock so tests can verify restart persistence
    MOCK_MEMORY_STORE_PATH: str = str((_BACKEND_DIR / ".mock_hindsight_store.json").as_posix())

    # Groq LLM configuration
    LLM_MODE: Literal["groq", "test_mock"] = "groq"
    GROQ_API_KEY: str = ""
    GROQ_MODEL: str = "llama-3.3-70b-versatile"
    GROQ_TEMPERATURE: float = 0.15

    # Upload & rate limits
    MAX_UPLOAD_SIZE_MB: int = 10
    RATE_LIMIT_DEFAULT: str = "120/minute"
    RATE_LIMIT_AUTH: str = "20/minute"

    # Bootstrap credentials (override via environment in deployment)
    BOOTSTRAP_ADMIN_EMAIL: str = "admin@cybersage.local"
    BOOTSTRAP_ADMIN_PASSWORD: str = "CyberSage!Admin2026"

    SIGMA_RULES_DIR: str = str((_REPO_ROOT / "sigma_rules").as_posix())
    SAMPLE_DATA_DIR: str = str((_REPO_ROOT / "sample_data").as_posix())

    @property
    def allowed_origins_list(self) -> list[str]:
        return [origin.strip() for origin in self.ALLOWED_ORIGINS.split(",") if origin.strip()]

    @property
    def max_upload_bytes(self) -> int:
        return self.MAX_UPLOAD_SIZE_MB * 1024 * 1024


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached application settings instance."""
    return Settings()
