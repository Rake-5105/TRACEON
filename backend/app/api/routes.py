"""Development health and version endpoints."""

import logging

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse
from redis.exceptions import RedisError
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

from app.core.auth import require_dev_api_token

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/v1", dependencies=[Depends(require_dev_api_token)])
PROJECT_TITLE = (
    "AI-Powered Email Threat Detection, GeoLocation and Forensic Intelligence Platform"
)


@router.get("/health/live", name="liveness")
def liveness() -> dict[str, str]:
    """Report process responsiveness; dependency state is not implied."""

    return {"status": "alive"}


@router.get("/health/ready", name="readiness")
def readiness(request: Request) -> JSONResponse:
    """Check actual PostgreSQL and Redis connectivity without exposing details."""

    checks = check_dependencies(request)
    ready = all(checks.values())
    body = {
        "status": "ready" if ready else "not_ready",
        "dependencies": {
            name: "available" if available else "unavailable"
            for name, available in checks.items()
        },
        "request_id": request.state.request_id,
    }
    return JSONResponse(status_code=200 if ready else 503, content=body)


@router.get("/version", name="version")
def version(request: Request) -> dict[str, str]:
    """Return the product identity and app version, without host details."""

    return {
        "project": PROJECT_TITLE,
        "version": request.app.state.settings.app_version,
    }


def check_dependencies(request: Request) -> dict[str, bool]:
    """Run bounded connectivity probes against required services."""

    engine = request.app.state.database_engine
    redis_client = request.app.state.redis_client
    try:
        with engine.connect() as connection:
            connection.execute(text("SELECT 1"))
        postgres_ok = True
    except (SQLAlchemyError, OSError):
        postgres_ok = False
        logger.warning("readiness_dependency_unavailable", extra={"dependency": "postgresql"})
    try:
        redis_ok = bool(redis_client.ping())
    except (RedisError, OSError, RuntimeError):
        redis_ok = False
        logger.warning("readiness_dependency_unavailable", extra={"dependency": "redis"})
    return {"postgresql": postgres_ok, "redis": redis_ok}
