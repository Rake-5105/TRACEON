"""Unit tests for health, version, auth and safe errors."""

from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi import Request
from fastapi.testclient import TestClient
from pydantic import ValidationError

from app.api import routes
from app.core.config import Settings
from app.main import create_app

TOKEN = "unit-test-token-that-is-long-enough-0001"


@pytest.fixture
def client(settings: Settings) -> Iterator[TestClient]:
    app = create_app(settings)
    with TestClient(app, raise_server_exceptions=False) as test_client:
        yield test_client


def auth_headers() -> dict[str, str]:
    return {"Authorization": f"Bearer {TOKEN}"}


def test_liveness_is_process_only_and_authenticated(client: TestClient) -> None:
    response = client.get("/api/v1/health/live", headers=auth_headers())
    assert response.status_code == 200
    assert response.json() == {"status": "alive"}


def test_health_endpoints_require_token(client: TestClient) -> None:
    response = client.get("/api/v1/health/ready")
    assert response.status_code == 401
    assert "detail" not in response.json()
    assert response.json()["error"]["code"] == "unauthorized"


def test_readiness_when_dependencies_are_available(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        routes,
        "check_dependencies",
        lambda _request: {"postgresql": True, "redis": True},
    )
    response = client.get("/api/v1/health/ready", headers=auth_headers())
    assert response.status_code == 200
    assert response.json()["status"] == "ready"
    assert response.json()["dependencies"] == {"postgresql": "available", "redis": "available"}


def test_readiness_when_dependency_is_unavailable(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        routes,
        "check_dependencies",
        lambda _request: {"postgresql": False, "redis": True},
    )
    response = client.get("/api/v1/health/ready", headers=auth_headers())
    assert response.status_code == 503
    assert response.json()["status"] == "not_ready"
    assert response.json()["dependencies"]["postgresql"] == "unavailable"


def test_version_reports_official_project_and_version(client: TestClient) -> None:
    response = client.get("/api/v1/version", headers=auth_headers())
    assert response.status_code == 200
    assert response.json() == {
        "project": (
            "AI-Powered Email Threat Detection, GeoLocation and "
            "Forensic Intelligence Platform"
        ),
        "version": "0.1.0-test",
    }


def test_request_correlation_id_is_returned(client: TestClient) -> None:
    response = client.get(
        "/api/v1/version",
        headers={**auth_headers(), "X-Request-ID": "phase01-check-17"},
    )
    assert response.headers["x-request-id"] == "phase01-check-17"


def test_invalid_configuration_rejects_short_token() -> None:
    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,
            app_env="development",
            app_version="0.1.0",
            database_url="postgresql+psycopg://local:local@localhost/example",
            redis_url="redis://localhost:6379/0",
            dev_api_token="short",
        )


def test_unexpected_error_is_sanitized(settings: Settings) -> None:
    app = create_app(settings)

    def explode(_request: Request) -> None:
        raise RuntimeError("secret=do-not-return-this")

    app.add_api_route("/api/v1/test-only-error", explode, methods=["GET"])
    with TestClient(app, raise_server_exceptions=False) as test_client:
        response = test_client.get("/api/v1/test-only-error", headers=auth_headers())
    assert response.status_code == 500
    body = response.text
    assert "do-not-return-this" not in body
    assert "traceback" not in body.lower()


@pytest.mark.integration
def test_live_dependency_readiness_and_migration() -> None:
    """This verifies actual TCP/service connectivity and Alembic state."""
    from sqlalchemy import create_engine, text

    env_file = Path(__file__).resolve().parents[2] / ".env"
    settings = Settings(_env_file=env_file, app_env="test")
    with TestClient(create_app(settings)) as client:
        response = client.get(
            "/api/v1/health/ready",
            headers={"Authorization": f"Bearer {settings.dev_api_token.get_secret_value()}"},
        )
    assert response.status_code == 200, response.text

    engine = create_engine(settings.database_url, pool_pre_ping=True)
    try:
        with engine.connect() as connection:
            revision = connection.execute(
                text("SELECT version_num FROM alembic_version")
            ).scalar_one()
        assert revision == "0006_phase10_infrastructure"
    finally:
        engine.dispose()
