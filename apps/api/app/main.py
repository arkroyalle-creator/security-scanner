"""FastAPI application factory, lifespan, middleware, and RFC 7807 error handlers."""

import re
import time
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from http import HTTPStatus

import structlog
from fastapi import FastAPI, Request, Response, status
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.api.health import router as health_router
from app.core.config import Settings, get_settings
from app.core.logging import configure_logging, correlation_id_ctx, get_logger
from app.core.redis import create_redis_client
from app.db.session import DatabaseSessionProvider, SqlAlchemyDbPinger, create_db_engine
from app.schemas.health import ProblemDetail

logger = get_logger(__name__)

_CORRELATION_ID_PATTERN = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_REQUEST_ID_HEADER = "X-Request-ID"


def _resolve_correlation_id(raw_value: str | None) -> str:
    """Accept safe ASCII request IDs or generate a fresh UUID4 to prevent log injection."""
    if raw_value is not None and _CORRELATION_ID_PATTERN.fullmatch(raw_value):
        return raw_value
    return str(uuid.uuid4())


def _http_status_phrase(status_code: int) -> str:
    try:
        return HTTPStatus(status_code).phrase
    except ValueError:
        return "HTTP Error"


@asynccontextmanager
async def _lifespan(app: FastAPI) -> AsyncIterator[None]:
    settings: Settings = app.state.settings
    redis_client = create_redis_client(settings)
    db_engine = create_db_engine(settings)

    app.state.redis = redis_client
    app.state.db = DatabaseSessionProvider(db_engine)
    app.state.db_pinger = SqlAlchemyDbPinger(db_engine)

    logger.info("api_started", app_name=settings.app_name, env=settings.env)
    try:
        yield
    finally:
        await redis_client.aclose()
        await db_engine.dispose()
        logger.info("api_stopped", app_name=settings.app_name, env=settings.env)


def create_app(settings: Settings | None = None) -> FastAPI:
    """Build and configure the FastAPI control-plane application."""
    resolved_settings = settings if settings is not None else get_settings()
    configure_logging(resolved_settings.log_level)

    app = FastAPI(
        title=resolved_settings.app_name,
        docs_url="/docs" if resolved_settings.env != "production" else None,
        redoc_url="/redoc" if resolved_settings.env != "production" else None,
        lifespan=_lifespan,
    )
    app.state.settings = resolved_settings

    @app.middleware("http")
    async def correlation_and_logging_middleware(
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        correlation_id = _resolve_correlation_id(request.headers.get(_REQUEST_ID_HEADER))
        token = correlation_id_ctx.set(correlation_id)
        request.state.correlation_id = correlation_id
        structlog.contextvars.clear_contextvars()
        structlog.contextvars.bind_contextvars(correlation_id=correlation_id)

        start = time.perf_counter()
        status_code = status.HTTP_500_INTERNAL_SERVER_ERROR
        try:
            response = await call_next(request)
            status_code = response.status_code
            response.headers[_REQUEST_ID_HEADER] = correlation_id
            return response
        finally:
            duration_ms = round((time.perf_counter() - start) * 1000.0, 2)
            logger.info(
                "http_request_completed",
                method=request.method,
                path=request.url.path,
                status_code=status_code,
                duration_ms=duration_ms,
            )
            structlog.contextvars.clear_contextvars()
            correlation_id_ctx.reset(token)

    async def http_exception_handler(request: Request, exc: Exception) -> JSONResponse:
        if not isinstance(exc, StarletteHTTPException):
            raise exc
        request_id = getattr(request.state, "correlation_id", None)
        problem = ProblemDetail(
            type="about:blank",
            title=_http_status_phrase(exc.status_code),
            status=exc.status_code,
            detail=str(exc.detail),
            request_id=request_id if isinstance(request_id, str) else None,
        )
        return JSONResponse(
            status_code=exc.status_code,
            content=problem.model_dump(),
            media_type="application/problem+json",
            headers=exc.headers,
        )

    async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
        logger.exception("unhandled_exception", error_type=type(exc).__name__)
        request_id = getattr(request.state, "correlation_id", None)
        problem = ProblemDetail(
            type="about:blank",
            title="Internal Server Error",
            status=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="An internal server error occurred.",
            request_id=request_id if isinstance(request_id, str) else None,
        )
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content=problem.model_dump(),
            media_type="application/problem+json",
        )

    app.add_exception_handler(StarletteHTTPException, http_exception_handler)
    app.add_exception_handler(Exception, unhandled_exception_handler)
    app.include_router(health_router)

    return app
