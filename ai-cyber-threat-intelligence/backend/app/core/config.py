from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict
from pydantic import SecretStr, ValidationInfo, field_validator
from functools import lru_cache

_ROOT_ENV_FILE = Path(__file__).resolve().parents[3] / ".env"
_DEVELOPMENT_SECRET_KEY = "development-only-change-this-secret-key"
_PLACEHOLDER_SECRET_KEYS = {
    _DEVELOPMENT_SECRET_KEY,
    "replace-with-a-long-random-secret-before-deployment",
}

class Settings(BaseSettings):
    app_name: str = "AI-Powered Cyber Security Threat Intelligence Platform"
    environment: str = "development"
    secret_key: SecretStr = SecretStr(_DEVELOPMENT_SECRET_KEY)
    access_token_minutes: int = 60
    database_url: str = "sqlite:///./storage/cyberintel.db"
    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173"
    upload_dir: str = "./storage/uploads"
    model_dir: str = "./storage/models"
    report_dir: str = "./storage/reports"
    ollama_base_url: str = "http://127.0.0.1:11434"
    ollama_model: str = "llama3.2:3b"
    ollama_timeout_seconds: int = 180
    max_upload_mb: int = 100
    demo_mode: bool = True
    model_config = SettingsConfigDict(
        env_file=_ROOT_ENV_FILE,
        extra="ignore",
        validate_default=True,
        hide_input_in_errors=True,
    )

    @field_validator("secret_key")
    @classmethod
    def require_production_secret(cls, secret_key: SecretStr, info: ValidationInfo):
        environment = info.data.get("environment", "development")
        if environment.strip().lower() == "production":
            secret_value = secret_key.get_secret_value().strip()
            if len(secret_value) < 32 or secret_value.lower() in {
                key.lower() for key in _PLACEHOLDER_SECRET_KEYS
            }:
                raise ValueError(
                    "SECRET_KEY must be a unique value of at least 32 characters in production"
                )
        return secret_key

    @property
    def cors_origin_list(self):
        return [x.strip() for x in self.cors_origins.split(",") if x.strip()]

@lru_cache
def get_settings(): return Settings()
settings = get_settings()
