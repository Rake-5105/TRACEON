"""SQLAlchemy and Redis connection factories."""

from redis import Redis
from sqlalchemy import Engine, create_engine

from app.core.config import Settings


def create_database_engine(settings: Settings) -> Engine:
    """Create a bounded sync pool suitable for the local API process."""

    return create_engine(
        settings.database_url,
        pool_pre_ping=True,
        pool_size=5,
        max_overflow=2,
        pool_timeout=5,
        pool_recycle=1800,
    )


def create_redis_client(settings: Settings) -> Redis:
    """Create a bounded Redis client using the configured URL."""

    return Redis.from_url(
        settings.redis_url,
        decode_responses=True,
        socket_connect_timeout=2,
        socket_timeout=2,
        health_check_interval=30,
    )
