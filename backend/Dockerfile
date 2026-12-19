FROM ghcr.io/astral-sh/uv:0.11.3 AS uvbin
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOME=/home/app \
    UV_PROJECT_ENVIRONMENT=/app/.venv \
    UV_CACHE_DIR=/home/app/.cache/uv \
    UV_LINK_MODE=copy

COPY --from=uvbin /uv /uvx /usr/local/bin/
WORKDIR /app
COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project
COPY --chown=10001:10001 app ./app
COPY --chown=10001:10001 alembic ./alembic
COPY --chown=10001:10001 alembic.ini ./alembic.ini
RUN chown -R 10001:10001 /app && mkdir -p /home/app/.cache/uv && chown -R 10001:10001 /home/app
USER 10001:10001
EXPOSE 8000
CMD ["sh", "-c", "uv run --frozen alembic upgrade head && uv run --frozen uvicorn app.main:app --host 0.0.0.0 --port 8000 --no-access-log"]
