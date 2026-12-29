"""Health probe and RFC 7807 Problem Details schemas."""

from typing import Literal

from pydantic import BaseModel


class HealthResponse(BaseModel):
    """Response body for GET /healthz."""

    status: Literal["ok"] = "ok"


class ReadyResponse(BaseModel):
    """Response body for GET /readyz."""

    status: Literal["ready", "not_ready"]
    redis: Literal["ok", "unreachable"]
    postgres: Literal["ok", "unreachable"]


class ProblemDetail(BaseModel):
    """RFC 7807 error envelope for HTTP and unhandled exceptions."""

    type: str = "about:blank"
    title: str
    status: int
    detail: str
    request_id: str | None = None
