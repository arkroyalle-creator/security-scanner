"""FastAPI application factory, lifespan, middleware, and RFC 7807 error handlers."""

import re
import time
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from http import HTTPStatus

import structlog
from fastapi import FastAPI, Request, Response, status
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.api.health import router as health_router
from app.api.v1.router import api_v1_router
from app.core.auth import AsyncJWKSClient, AuthenticationError
from app.core.circuit_breaker import QueueCircuitBreakerOpenError
from app.core.config import Settings, get_settings
from app.core.guardrails.domain_validator import InvalidHostnameError
from app.core.guardrails.ssrf import SSRFBlockedError
from app.core.logging import configure_logging, correlation_id_ctx, get_logger
from app.core.metrics import PrometheusMetricsRegistry
from app.core.queue import ArqScanQueue
from app.core.rate_limit import RateLimitExceededError, ServiceUnavailableError
from app.core.redis import create_redis_client
from app.core.signed_urls import InvalidSignedTokenError
from app.db.session import DatabaseSessionProvider, SqlAlchemyDbPinger, create_db_engine
from app.schemas.health import ProblemDetail
from app.services.exceptions import (
    ApiKeyNotFoundError,
    ConflictError,
    DomainAlreadyExistsError,
    DomainNotFoundError,
    DomainNotVerifiedError,
    DomainVerificationFailedError,
    FindingCommentNotFoundError,
    FindingNotFoundError,
    ForbiddenError,
    InvalidNotificationConfigError,
    MemberNotFoundError,
    NotificationChannelNotFoundError,
    OrganizationNotFoundError,
    PassiveCheckTimeoutError,
    QuotaExceededError,
    ReportIntegrityError,
    ReportNotFoundError,
    ScanNotFoundError,
    ScanStateConflictError,
    ValidationRuleError,
)

logger = get_logger(__name__)

_CORRELATION_ID_PATTERN = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_SAFE_ROUTE_PREFIX_RE = re.compile(r"^/[A-Za-z0-9/_-]{1,64}$")
_REQUEST_ID_HEADER = "X-Request-ID"


def _resolve_correlation_id(raw_value: str | None) -> str:
    """Accept safe ASCII request IDs or generate a fresh UUID4 to prevent log injection."""
    if raw_value is not None and _CORRELATION_ID_PATTERN.fullmatch(raw_value):
        return raw_value
    return str(uuid.uuid4())


def _resolve_path_template(request: Request) -> str:
    """Resolve full FastAPI route template (e.g. /api/v1/orgs/{org_id}/scans) for metrics."""
    route = request.scope.get("route")
    raw_path = getattr(route, "path", None)
    if not isinstance(raw_path, str):
        return "/unmatched"
    path_params = request.scope.get("path_params")
    if isinstance(path_params, dict):
        try:
            concrete = raw_path.format(**path_params)
        except (KeyError, ValueError):
            concrete = ""
        req_path = request.url.path
        if concrete and req_path.endswith(concrete):
            prefix = req_path[: len(req_path) - len(concrete)]
            if not prefix or _SAFE_ROUTE_PREFIX_RE.fullmatch(prefix):
                return f"{prefix}{raw_path}"
    return raw_path


def _http_status_phrase(status_code: int) -> str:
    try:
        return HTTPStatus(status_code).phrase
    except ValueError:
        return "HTTP Error"


def _problem_response(
    request: Request,
    *,
    status_code: int,
    detail: str,
    problem_type: str = "about:blank",
    title: str | None = None,
    headers: dict[str, str] | None = None,
) -> JSONResponse:
    request_id = getattr(request.state, "correlation_id", None)
    problem = ProblemDetail(
        type=problem_type,
        title=title if title is not None else _http_status_phrase(status_code),
        status=status_code,
        detail=detail,
        request_id=request_id if isinstance(request_id, str) else None,
    )
    return JSONResponse(
        status_code=status_code,
        content=problem.model_dump(),
        media_type="application/problem+json",
        headers=headers,
    )


@asynccontextmanager
async def _lifespan(app: FastAPI) -> AsyncIterator[None]:
    settings: Settings = app.state.settings
    redis_client = create_redis_client(settings)
    db_engine = create_db_engine(settings)
    scan_queue = await ArqScanQueue.create(settings)

    app.state.redis = redis_client
    app.state.db = DatabaseSessionProvider(db_engine)
    app.state.db_pinger = SqlAlchemyDbPinger(db_engine)
    app.state.scan_queue = scan_queue

    logger.info("api_started", app_name=settings.app_name, env=settings.env)
    try:
        yield
    finally:
        await scan_queue.close()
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
    app.state.metrics = PrometheusMetricsRegistry()
    app.state.jwks_client = (
        AsyncJWKSClient(
            resolved_settings.supabase_jwks_url,
            cache_ttl_seconds=resolved_settings.jwks_cache_ttl_seconds,
        )
        if resolved_settings.supabase_jwks_url is not None
        else None
    )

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
            try:
                response = await call_next(request)
            except Exception as exc:
                # Convert unhandled errors inside CORSMiddleware so browsers still receive
                # RFC 7807 500 envelopes with valid Access-Control-Allow-Origin headers.
                logger.exception("unhandled_exception", error_type=type(exc).__name__)
                response = _problem_response(
                    request,
                    status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                    title="Internal Server Error",
                    detail="An internal server error occurred.",
                )
            status_code = response.status_code
            response.headers[_REQUEST_ID_HEADER] = correlation_id
            return response
        finally:
            elapsed_seconds = time.perf_counter() - start
            duration_ms = round(elapsed_seconds * 1000.0, 2)
            path_template = _resolve_path_template(request)
            app.state.metrics.observe_http_request(
                method=request.method,
                path_template=path_template,
                status_code=status_code,
                duration_seconds=elapsed_seconds,
            )
            logger.info(
                "http_request_completed",
                method=request.method,
                path=request.url.path,
                status_code=status_code,
                duration_ms=duration_ms,
            )
            structlog.contextvars.clear_contextvars()
            correlation_id_ctx.reset(token)

    app.add_middleware(
        CORSMiddleware,
        allow_origins=resolved_settings.cors_origins_list,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=[
            "Authorization",
            "Content-Type",
            "X-User-ID",
            "X-API-Key",
            "X-SecScan-Trigger",
            "X-Request-ID",
            "Idempotency-Key",
        ],
        expose_headers=[
            "X-Request-ID",
            "X-RateLimit-Limit",
            "X-RateLimit-Remaining",
            "X-RateLimit-Reset",
            "Retry-After",
            "Content-Disposition",
        ],
    )

    async def validation_error_handler(request: Request, exc: Exception) -> JSONResponse:
        if not isinstance(exc, RequestValidationError):
            raise exc
        errors = exc.errors()
        if errors:
            first = errors[0]
            loc = ".".join(str(part) for part in first.get("loc", ()))
            msg = str(first.get("msg", "Request validation failed."))
            detail = f"{loc}: {msg}" if loc else msg
        else:
            detail = "Request validation failed."
        return _problem_response(
            request,
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            problem_type="urn:secscan:error:validation-error",
            title="Validation Error",
            detail=detail,
        )

    async def http_exception_handler(request: Request, exc: Exception) -> JSONResponse:
        if not isinstance(exc, StarletteHTTPException):
            raise exc
        return _problem_response(
            request,
            status_code=exc.status_code,
            detail=str(exc.detail),
            headers=dict(exc.headers) if exc.headers else None,
        )

    async def authentication_error_handler(request: Request, exc: Exception) -> JSONResponse:
        detail = exc.detail if isinstance(exc, AuthenticationError) else "Authentication required."
        return _problem_response(
            request,
            status_code=status.HTTP_401_UNAUTHORIZED,
            problem_type="urn:secscan:error:unauthorized",
            title="Unauthorized",
            detail=detail,
            headers={"WWW-Authenticate": "Bearer"},
        )

    async def rate_limit_handler(request: Request, exc: Exception) -> JSONResponse:
        if not isinstance(exc, RateLimitExceededError):
            raise exc
        return _problem_response(
            request,
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            problem_type="urn:secscan:error:rate-limit-exceeded",
            title="Too Many Requests",
            detail=exc.detail,
            headers={
                "Retry-After": str(exc.result.reset_after_seconds),
                "X-RateLimit-Limit": str(exc.result.limit),
                "X-RateLimit-Remaining": str(exc.result.remaining),
                "X-RateLimit-Reset": str(exc.result.reset_after_seconds),
            },
        )

    async def service_unavailable_handler(request: Request, exc: Exception) -> JSONResponse:
        return _problem_response(
            request,
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            problem_type="urn:secscan:error:service-unavailable",
            title="Service Unavailable",
            detail=str(exc),
        )

    async def queue_circuit_breaker_handler(request: Request, exc: Exception) -> JSONResponse:
        if not isinstance(exc, QueueCircuitBreakerOpenError):
            raise exc
        return _problem_response(
            request,
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            problem_type="https://secscan.ai/problems/queue-overloaded",
            title="Service Temporarily Overloaded",
            detail=str(exc),
            headers={"Retry-After": str(exc.retry_after_seconds)},
        )

    async def passive_timeout_handler(request: Request, exc: Exception) -> JSONResponse:
        return _problem_response(
            request,
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            problem_type="urn:secscan:error:passive-check-timeout",
            title="Gateway Timeout",
            detail=str(exc),
        )

    async def invalid_hostname_handler(request: Request, exc: Exception) -> JSONResponse:
        return _problem_response(
            request,
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            problem_type="urn:secscan:error:invalid-hostname",
            title="Invalid Hostname",
            detail=str(exc),
        )

    async def ssrf_blocked_handler(request: Request, exc: Exception) -> JSONResponse:
        return _problem_response(
            request,
            status_code=status.HTTP_403_FORBIDDEN,
            problem_type="urn:secscan:error:ssrf-blocked",
            title="Target Blocked by SSRF Guardrail",
            detail=str(exc),
        )

    async def quota_exceeded_handler(request: Request, exc: Exception) -> JSONResponse:
        return _problem_response(
            request,
            status_code=status.HTTP_403_FORBIDDEN,
            problem_type="urn:secscan:error:quota-exceeded",
            title="Plan Quota Exceeded",
            detail=str(exc),
        )

    async def domain_exists_handler(request: Request, exc: Exception) -> JSONResponse:
        return _problem_response(
            request,
            status_code=status.HTTP_409_CONFLICT,
            problem_type="urn:secscan:error:domain-already-exists",
            title="Domain Already Exists",
            detail=str(exc),
        )

    async def domain_not_found_handler(request: Request, exc: Exception) -> JSONResponse:
        return _problem_response(
            request,
            status_code=status.HTTP_404_NOT_FOUND,
            problem_type="urn:secscan:error:domain-not-found",
            title="Domain Not Found",
            detail=str(exc),
        )

    async def domain_not_verified_handler(request: Request, exc: Exception) -> JSONResponse:
        return _problem_response(
            request,
            status_code=status.HTTP_403_FORBIDDEN,
            problem_type="urn:secscan:error:domain-not-verified",
            title="Domain Ownership Not Verified",
            detail=str(exc),
        )

    async def scan_not_found_handler(request: Request, exc: Exception) -> JSONResponse:
        return _problem_response(
            request,
            status_code=status.HTTP_404_NOT_FOUND,
            problem_type="urn:secscan:error:scan-not-found",
            title="Scan Job Not Found",
            detail=str(exc),
        )

    async def scan_state_conflict_handler(request: Request, exc: Exception) -> JSONResponse:
        return _problem_response(
            request,
            status_code=status.HTTP_409_CONFLICT,
            problem_type="urn:secscan:error:scan-state-conflict",
            title="Scan State Conflict",
            detail=str(exc),
        )

    async def finding_not_found_handler(request: Request, exc: Exception) -> JSONResponse:
        return _problem_response(
            request,
            status_code=status.HTTP_404_NOT_FOUND,
            problem_type="urn:secscan:error:finding-not-found",
            title="Finding Not Found",
            detail=str(exc),
        )

    async def finding_comment_not_found_handler(
        request: Request,
        exc: Exception,
    ) -> JSONResponse:
        return _problem_response(
            request,
            status_code=status.HTTP_404_NOT_FOUND,
            problem_type="urn:secscan:error:finding-comment-not-found",
            title="Finding Comment Not Found",
            detail=str(exc),
        )

    async def report_not_found_handler(request: Request, exc: Exception) -> JSONResponse:
        return _problem_response(
            request,
            status_code=status.HTTP_404_NOT_FOUND,
            problem_type="urn:secscan:error:report-not-found",
            title="Scan Report Not Found",
            detail=str(exc),
        )

    async def report_integrity_handler(request: Request, exc: Exception) -> JSONResponse:
        logger.error("report_integrity_failure", detail=str(exc))
        return _problem_response(
            request,
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            problem_type="urn:secscan:error:report-integrity-error",
            title="Report Integrity Verification Failed",
            detail="Stored report artifact failed integrity verification.",
        )

    async def notification_channel_not_found_handler(
        request: Request,
        exc: Exception,
    ) -> JSONResponse:
        return _problem_response(
            request,
            status_code=status.HTTP_404_NOT_FOUND,
            problem_type="urn:secscan:error:notification-channel-not-found",
            title="Notification Channel Not Found",
            detail=str(exc),
        )

    async def invalid_notification_config_handler(
        request: Request,
        exc: Exception,
    ) -> JSONResponse:
        return _problem_response(
            request,
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            problem_type="urn:secscan:error:invalid-notification-config",
            title="Invalid Notification Configuration",
            detail=str(exc),
        )

    async def api_key_not_found_handler(request: Request, exc: Exception) -> JSONResponse:
        return _problem_response(
            request,
            status_code=status.HTTP_404_NOT_FOUND,
            problem_type="urn:secscan:error:api-key-not-found",
            title="API Key Not Found",
            detail=str(exc),
        )

    async def org_not_found_handler(request: Request, exc: Exception) -> JSONResponse:
        return _problem_response(
            request,
            status_code=status.HTTP_404_NOT_FOUND,
            problem_type="urn:secscan:error:organization-not-found",
            title="Organization Not Found",
            detail=str(exc),
        )

    async def member_not_found_handler(request: Request, exc: Exception) -> JSONResponse:
        return _problem_response(
            request,
            status_code=status.HTTP_404_NOT_FOUND,
            problem_type="urn:secscan:error:member-not-found",
            title="Organization Member Not Found",
            detail=str(exc),
        )

    async def forbidden_error_handler(request: Request, exc: Exception) -> JSONResponse:
        return _problem_response(
            request,
            status_code=status.HTTP_403_FORBIDDEN,
            problem_type="urn:secscan:error:forbidden",
            title="Forbidden",
            detail=str(exc),
        )

    async def conflict_error_handler(request: Request, exc: Exception) -> JSONResponse:
        return _problem_response(
            request,
            status_code=status.HTTP_409_CONFLICT,
            problem_type="urn:secscan:error:conflict",
            title="Conflict",
            detail=str(exc),
        )

    async def verification_failed_handler(request: Request, exc: Exception) -> JSONResponse:
        return _problem_response(
            request,
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            problem_type="urn:secscan:error:domain-verification-failed",
            title="Domain Verification Failed",
            detail=str(exc),
        )

    async def validation_rule_handler(request: Request, exc: Exception) -> JSONResponse:
        return _problem_response(
            request,
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            problem_type="urn:secscan:error:validation-error",
            title="Validation Error",
            detail=str(exc),
        )

    async def invalid_signed_token_handler(request: Request, exc: Exception) -> JSONResponse:
        return _problem_response(
            request,
            status_code=status.HTTP_401_UNAUTHORIZED,
            problem_type="urn:secscan:error:invalid-signed-token",
            title="Invalid or Expired Share Link",
            detail=str(exc),
        )

    async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
        logger.exception("unhandled_exception", error_type=type(exc).__name__)
        return _problem_response(
            request,
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            title="Internal Server Error",
            detail="An internal server error occurred.",
        )

    app.add_exception_handler(RequestValidationError, validation_error_handler)
    app.add_exception_handler(StarletteHTTPException, http_exception_handler)
    app.add_exception_handler(AuthenticationError, authentication_error_handler)
    app.add_exception_handler(RateLimitExceededError, rate_limit_handler)
    app.add_exception_handler(QueueCircuitBreakerOpenError, queue_circuit_breaker_handler)
    app.add_exception_handler(ServiceUnavailableError, service_unavailable_handler)
    app.add_exception_handler(PassiveCheckTimeoutError, passive_timeout_handler)
    app.add_exception_handler(InvalidHostnameError, invalid_hostname_handler)
    app.add_exception_handler(SSRFBlockedError, ssrf_blocked_handler)
    app.add_exception_handler(QuotaExceededError, quota_exceeded_handler)
    app.add_exception_handler(DomainAlreadyExistsError, domain_exists_handler)
    app.add_exception_handler(DomainNotFoundError, domain_not_found_handler)
    app.add_exception_handler(DomainNotVerifiedError, domain_not_verified_handler)
    app.add_exception_handler(ScanNotFoundError, scan_not_found_handler)
    app.add_exception_handler(ScanStateConflictError, scan_state_conflict_handler)
    app.add_exception_handler(FindingNotFoundError, finding_not_found_handler)
    app.add_exception_handler(FindingCommentNotFoundError, finding_comment_not_found_handler)
    app.add_exception_handler(ReportNotFoundError, report_not_found_handler)
    app.add_exception_handler(ReportIntegrityError, report_integrity_handler)
    app.add_exception_handler(
        NotificationChannelNotFoundError,
        notification_channel_not_found_handler,
    )
    app.add_exception_handler(
        InvalidNotificationConfigError,
        invalid_notification_config_handler,
    )
    app.add_exception_handler(ApiKeyNotFoundError, api_key_not_found_handler)
    app.add_exception_handler(OrganizationNotFoundError, org_not_found_handler)
    app.add_exception_handler(MemberNotFoundError, member_not_found_handler)
    app.add_exception_handler(ForbiddenError, forbidden_error_handler)
    app.add_exception_handler(ConflictError, conflict_error_handler)
    app.add_exception_handler(DomainVerificationFailedError, verification_failed_handler)
    app.add_exception_handler(ValidationRuleError, validation_rule_handler)
    app.add_exception_handler(InvalidSignedTokenError, invalid_signed_token_handler)
    app.add_exception_handler(Exception, unhandled_exception_handler)

    app.include_router(health_router)
    app.include_router(api_v1_router)

    return app
