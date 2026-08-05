"""Runtime configuration for the gateway and the ML pipeline.

Values come from the repository-root ``.env`` (see ``.env.example``). Both the
service and the training jobs import this module so a change to an endpoint or a
model path takes effect in one place.
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

REPO_ROOT = Path(__file__).resolve().parents[3]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=str(REPO_ROOT / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    # ---- paths ----
    project_root: Path = REPO_ROOT
    models_root: Path = REPO_ROOT / "models"
    datasets_root: Path = REPO_ROOT / "datasets"

    # ---- postgres ----
    database_url: str = "postgresql+psycopg2://aisec:aisec_dev_password@127.0.0.1:5432/aisec"

    # ---- redis ----
    redis_url: str = "redis://127.0.0.1:6379/0"
    redis_cache_db: int = 1
    redis_ratelimit_db: int = 2

    # ---- neo4j ----
    neo4j_uri: str = "bolt://127.0.0.1:7687"
    neo4j_user: str = "neo4j"
    neo4j_password: str = "aisec_neo4j_dev"

    # ---- minio ----
    minio_endpoint: str = "127.0.0.1:9000"
    minio_root_user: str = "aisecadmin"
    minio_root_password: str = "aisec_minio_dev_password"
    minio_secure: bool = False

    # ---- mlflow ----
    mlflow_tracking_uri: str = "http://127.0.0.1:5000"

    # ---- opa ----
    opa_url: str = "http://127.0.0.1:8181"

    # ---- upstream LLM (OpenAI-compatible) ----
    openai_base_url: str = "http://127.0.0.1:8001/v1"
    openai_api_key: str = "aisec-local-key"
    openai_model: str = "tinyllama-chat"

    # ---- gateway ----
    gateway_host: str = "127.0.0.1"
    gateway_port: int = 8100
    gateway_url: str = "http://127.0.0.1:8100"
    gateway_api_key: str = "aisec-gateway-key"
    gateway_device: str = "cuda"
    enable_reasoning_agent: bool = True
    enable_honeypot: bool = True

    # ---- model artifacts ----
    modernbert_model_path: Path = REPO_ROOT / "models" / "modernbert-security"
    qwen_base_model: str = "Qwen/Qwen2.5-1.5B-Instruct"
    qwen_lora_path: Path = REPO_ROOT / "models" / "security-qwen-lora"
    xgboost_model_path: Path = REPO_ROOT / "models" / "xgboost-risk"
    isoforest_model_path: Path = REPO_ROOT / "models" / "isolation-forest-behavior"

    # ---- backend ----
    backend_url: str = "http://127.0.0.1:8000"
    jwt_secret: str = "change-me"
    jwt_algorithm: str = "HS256"
    access_token_expire_minutes: int = 30
    refresh_token_expire_days: int = 7
    cookie_secure: bool = False
    cors_origins: str = "http://localhost:3000"

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]

    @property
    def sqlalchemy_url(self) -> str:
        return self.database_url


@lru_cache
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
