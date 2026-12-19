"""Shared test settings use isolated, unreachable ports and a test-only token."""

import pytest

from app.core.config import Settings


@pytest.fixture
def settings() -> Settings:
    return Settings(
        _env_file=None,
        app_env="test",
        app_version="0.1.0-test",
        database_url="postgresql+psycopg://test:test@127.0.0.1:1/test_db",
        redis_url="redis://127.0.0.1:1/0",
        dev_api_token="unit-test-token-that-is-long-enough-0001",
        cors_origins="http://127.0.0.1:5173",
    )
