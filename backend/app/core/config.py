"""Backend configuration, read from the repository-root .env."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

REPO_ROOT = Path(__file__).resolve().parents[3]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=str(REPO_ROOT / ".env"), env_file_encoding="utf-8",
        extra="ignore", case_sensitive=False,
    )

    database_url: str = "postgresql+psycopg2://aisec:aisec_dev_password@127.0.0.1:5432/aisec"
    redis_url: str = "redis://127.0.0.1:6379/0"

    # The backend talks to the gateway, never to the model provider. That is the
    # architectural invariant the whole product rests on.
    gateway_url: str = "http://127.0.0.1:8100"
    gateway_api_key: str = "aisec-gateway-key"
    openai_model: str = "tinyllama-chat"

    backend_port: int = 8000
    jwt_secret: str = "change-me"
    jwt_algorithm: str = "HS256"
    access_token_expire_minutes: int = 30
    refresh_token_expire_days: int = 7
    cookie_secure: bool = False
    cors_origins: str = "http://localhost:3000"

    admin_email: str = "admin@aisec.local"
    admin_password: str = "Admin#12345"
    demo_user_email: str = "user@aisec.local"
    demo_user_password: str = "User#12345"

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]


@lru_cache
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
