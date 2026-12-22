"""FastAPI application factory and development entry point."""

import logging
import re
import time
import uuid
from collections import deque
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, Response
from sqlalchemy.exc import SQLAlchemyError

from app.api.routes import router
from app.connectors.audit import record as record_audit
from app.connectors.contract import Unavailable
from app.connectors.routes import callbacks
from app.connectors.routes import router as mailbox_router
from app.core.config import Settings, get_settings
from app.core.logging_config import configure_logging, correlation_id_var
from app.db.connections import create_database_engine, create_redis_client
from app.evidence.routes import router as evidence_router
from app.insights.routes import router as insights_router
from app.intelligence.routes import router as intelligence_router
from app.monitoring.routes import notifications, streams
from app.response.routes import router as response_router

logger = logging.getLogger(__name__)
audit_logger = logging.getLogger("traceon.audit")
_REQUEST_ID_PATTERN = re.compile(r"^[A-Za-z0-9._:-]{1,96}$")


async def mailbox_boundary(
    request: Request, call_next: Callable[[Request], Awaitable[Response]]
) -> Response:
    def denied(status: int, code: str) -> JSONResponse:
        return JSONResponse(
            status_code=status,
            content={
                "error": {
                    "code": code,
                    "message": code.replace("_", " "),
                    "request_id": request.state.request_id,
                }
            },
        )

    svc = getattr(request.app.state, "mailboxes", None)
    if len(request.scope["query_string"]) > 8192:
        return denied(400, "invalid_query")
    if request.method == "POST":
        if svc is None:
            return denied(503, "connectors_disabled")
        if request.headers.get("origin") != svc.config.origin:
            return denied(403, "origin_denied")
        size = request.headers.get("content-length", "")
        local_eml = re.fullmatch(
            r"/api/v1/mailboxes/evidence/[0-9a-f]{32}/[0-9a-f]{32}/eml",
            request.url.path,
        )
        limit = 1048576 if local_eml else 4096
        if (
            not size.isascii()
            or not size.isdecimal()
            or len(size) > len(str(limit))
            or int(size) > limit
            or "transfer-encoding" in request.headers
        ):
            return denied(413, "invalid_request_size")
    elif (
        request.url.path.startswith("/api/v1/mailboxes/oauth/")
        and svc is not None
        and f"{request.url.scheme}://{request.url.netloc}" != svc.config.callback_origin
    ):
        return denied(403, "callback_origin_denied")
    try:
        return await call_next(request)
    except Exception:
        # Catch before Starlette and Uvicorn can log provider exception details.
        logger.error("mailbox_internal_error")
        return denied(500, "internal_error")


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    settings: Settings = app.state.settings
    configure_logging(settings.log_level)
    app.state.database_engine = create_database_engine(settings)
    app.state.redis_client = create_redis_client(settings)
    app.state.mailboxes = None
    if settings.mailbox_private_dir and settings.app_env == "development":
        try:
            from app.connectors.runtime import configure_mailboxes
        except ImportError:
            logger.warning("local_connector_dependencies_unavailable")
        else:
            configure_mailboxes(app, settings.mailbox_private_dir)
    try:
        yield
    finally:
        app.state.redis_client.close()
        app.state.database_engine.dispose()


def create_app(settings: Settings | None = None) -> FastAPI:
    """Construct an app with explicit settings for deterministic tests."""

    resolved_settings = settings or get_settings()
    app = FastAPI(
        title="AI-Powered Email Threat Detection, GeoLocation and Forensic Intelligence Platform",
        version=resolved_settings.app_version,
        docs_url="/docs" if resolved_settings.app_env == "development" else None,
        redoc_url="/redoc" if resolved_settings.app_env == "development" else None,
        openapi_url="/openapi.json" if resolved_settings.app_env == "development" else None,
        lifespan=lifespan,
    )
    app.state.settings = resolved_settings
    app.state.active_mailbox_streams = 0
    app.state.graph_notification_attempts = deque()
    app.add_middleware(
        CORSMiddleware,
        allow_origins=resolved_settings.allowed_cors_origins,
        allow_credentials=False,
        allow_methods=["GET", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-Request-ID"],
        expose_headers=["X-Request-ID"],
    )
    app.include_router(router)
    app.include_router(mailbox_router)
    app.include_router(evidence_router)
    app.include_router(intelligence_router)
    app.include_router(insights_router)
    app.include_router(callbacks)
    app.include_router(streams)
    app.include_router(notifications)
    app.include_router(response_router)

    @app.middleware("http")
    async def request_context(request: Request, call_next):  # type: ignore[no-untyped-def]
        supplied = request.headers.get("x-request-id", "")
        request_id = supplied if _REQUEST_ID_PATTERN.fullmatch(supplied) else str(uuid.uuid4())
        request.state.request_id = request_id
        token = correlation_id_var.set(request_id)
        started = time.perf_counter()
        mailbox = request.url.path.startswith("/api/v1/mailboxes")
        try:
            if mailbox:
                response = await mailbox_boundary(request, call_next)
                response.headers["Cache-Control"] = "no-store"
                response.headers["Referrer-Policy"] = "no-referrer"
                response.headers["X-Content-Type-Options"] = "nosniff"
            else:
                response = await call_next(request)
            response.headers["X-Request-ID"] = request_id
            route = getattr(request.scope.get("route"), "path", None)
            if mailbox and (
                request.method != "GET"
                or response.status_code >= 400
                or (route and route.startswith("/api/v1/mailboxes/evidence/"))
                or getattr(request.state, "oauth_outcome", None)
            ):
                status = response.status_code
                actor = getattr(request.state, "audit_actor", None)
                route = route or "/api/v1/mailboxes"
                outcome = getattr(request.state, "oauth_outcome", None) or (
                    "denied" if 400 <= status < 500 else "failed" if status >= 500 else "success"
                )
                event_id = uuid.uuid4().hex
                svc = getattr(request.app.state, "mailboxes", None)
                method = (
                    request.method
                    if request.method in {"GET", "POST", "PUT", "DELETE", "PATCH"}
                    else "OTHER"
                )
                if svc is not None:
                    try:
                        event_id = await run_in_threadpool(
                            record_audit,
                            svc,
                            actor,
                            method,
                            route,
                            status,
                            outcome,
                            request_id,
                        )
                    except (OSError, RuntimeError, SQLAlchemyError):
                        audit_logger.error("audit_storage_unavailable")
                audit_logger.info(
                    "mailbox_access",
                    extra={
                        "event_id": event_id,
                        "actor": actor,
                        "action": method,
                        "path": route,
                        "outcome": outcome,
                        "status_code": status,
                    },
                )
            logger.info(
                "http_request_complete",
                extra={
                    "method": request.method,
                    "path": "/api/v1/mailboxes" if mailbox else request.url.path,
                    "status_code": response.status_code,
                    "duration_ms": round((time.perf_counter() - started) * 1000, 2),
                },
            )
            return response
        finally:
            correlation_id_var.reset(token)

    @app.exception_handler(RequestValidationError)
    async def validation_error_handler(
        request: Request, _exc: RequestValidationError
    ) -> JSONResponse:
        return JSONResponse(
            status_code=422,
            content={
                "error": {
                    "code": "validation_error",
                    "message": "Request validation failed.",
                    "request_id": getattr(request.state, "request_id", "-"),
                }
            },
        )

    @app.exception_handler(HTTPException)
    async def http_error_handler(request: Request, exc: HTTPException) -> JSONResponse:
        detail: dict[str, str] = exc.detail if isinstance(exc.detail, dict) else {}
        return JSONResponse(
            status_code=exc.status_code,
            headers=exc.headers,
            content={
                "error": {
                    "code": detail.get("code", "http_error"),
                    "message": detail.get("message", "The request could not be completed."),
                    "request_id": getattr(request.state, "request_id", "-"),
                }
            },
        )

    @app.exception_handler(Exception)
    async def unexpected_error_handler(request: Request, exc: Exception) -> JSONResponse:
        if request.url.path.startswith("/api/v1/mailboxes"):
            logger.error("mailbox_internal_error")
        else:
            logger.error("unhandled_application_error")
        return JSONResponse(
            status_code=500,
            content={
                "error": {
                    "code": "internal_error",
                    "message": "An internal error occurred.",
                    "request_id": getattr(request.state, "request_id", "-"),
                }
            },
        )

    @app.exception_handler(Unavailable)
    async def mailbox_error(request: Request, exc: Unavailable) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status,
            headers={"Retry-After": str(exc.retry)} if exc.retry else None,
            content={
                "error": {
                    "code": exc.code,
                    "message": exc.code.replace("_", " "),
                    "request_id": request.state.request_id,
                }
            },
        )

    return app


app = create_app()
