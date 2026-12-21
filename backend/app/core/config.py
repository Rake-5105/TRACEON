"""Validated environment-based application settings."""

from functools import lru_cache
from typing import Literal

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime configuration; secrets have no insecure defaults."""

    model_config = SettingsConfigDict(
        env_file="../.env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    app_env: Literal["development", "test", "production"]
    app_version: str = Field(min_length=1, max_length=32)
    database_url: str = Field(min_length=1, repr=False)
    redis_url: str = Field(min_length=1, repr=False)
    dev_api_token: SecretStr = Field(min_length=32, repr=False)
    log_level: str = "INFO"
    cors_origins: str = ""
    mailbox_private_dir: str = Field(default="", repr=False)
    ti_urlhaus_enabled: bool = False
    ti_urlhaus_key: SecretStr = Field(default=SecretStr(""), repr=False)
    ti_urlhaus_interval: int = Field(default=1800, ge=300, le=86400)
    ti_abuseipdb_enabled: bool = False
    ti_abuseipdb_key: SecretStr = Field(default=SecretStr(""), repr=False)
    ti_abuseipdb_interval: int = Field(default=21600, ge=21600, le=86400)
    ti_cache_seconds: int = Field(default=86400, ge=3600, le=604800)

    @field_validator("dev_api_token")
    @classmethod
    def require_long_local_token(cls, value: SecretStr) -> SecretStr:
        if len(value.get_secret_value()) < 32:
            raise ValueError("DEV_API_TOKEN must contain at least 32 characters")
        return value

    @property
    def allowed_cors_origins(self) -> list[str]:
        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
