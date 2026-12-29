"""Async SQLAlchemy 2.0 engine, session factory, FastAPI dependency, and health probe."""

import asyncio
from collections.abc import AsyncIterator
from typing import Protocol, runtime_checkable
from uuid import UUID

from fastapi import Request
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from app.core.config import Settings
from app.core.logging import get_logger

logger = get_logger(__name__)


def create_db_engine(settings: Settings) -> AsyncEngine:
    """Create a pooled non-blocking AsyncEngine using asyncpg."""
    return create_async_engine(
        str(settings.database_url),
        pool_pre_ping=True,
        pool_size=5,
        max_overflow=10,
        connect_args={"timeout": settings.db_ping_timeout_seconds},
    )


def create_session_factory(engine: AsyncEngine) -> async_sessionmaker[AsyncSession]:
    """Build an async_sessionmaker bound to the given AsyncEngine."""
    return async_sessionmaker(
        bind=engine,
        class_=AsyncSession,
        expire_on_commit=False,
        autoflush=False,
    )


class DatabaseSessionProvider:
    """Typed container storing the engine and session factory on app.state."""

    def __init__(self, engine: AsyncEngine) -> None:
        self.engine = engine
        self.session_factory: async_sessionmaker[AsyncSession] = create_session_factory(engine)


async def get_db(request: Request) -> AsyncIterator[AsyncSession]:
    """FastAPI dependency yielding a request-scoped AsyncSession."""
    provider = getattr(request.app.state, "db", None)
    if not isinstance(provider, DatabaseSessionProvider):
        raise RuntimeError("Database provider is not initialized on app.state")
    async with provider.session_factory() as session:
        yield session


async def set_tenant_rls_context(session: AsyncSession, organization_id: UUID) -> None:
    """Bind transaction-local GUC app.current_org_id for PostgreSQL RLS defense-in-depth."""
    await session.execute(
        text("SELECT set_config('app.current_org_id', :org_id, true)"),
        {"org_id": str(organization_id)},
    )


async def _execute_select_one(engine: AsyncEngine) -> bool:
    async with engine.connect() as connection:
        result = await connection.execute(text("SELECT 1"))
        return bool(result.scalar_one() == 1)


async def ping_db(engine: AsyncEngine, timeout_seconds: float = 2.0) -> bool:
    """Verify live PostgreSQL connectivity within a bounded timeout."""
    try:
        return await asyncio.wait_for(_execute_select_one(engine), timeout=timeout_seconds)
    except (SQLAlchemyError, OSError, TimeoutError) as exc:
        logger.warning("postgres_ping_failed", error_type=type(exc).__name__)
        return False


@runtime_checkable
class AsyncDbPinger(Protocol):
    """Minimal async DB health protocol keeping HTTP routes decoupled from SQLAlchemy."""

    async def ping(self, timeout_seconds: float) -> bool:
        """Return True if PostgreSQL responds to a liveness query within timeout_seconds."""


class SqlAlchemyDbPinger:
    """AsyncEngine-backed implementation of AsyncDbPinger."""

    def __init__(self, engine: AsyncEngine) -> None:
        self._engine = engine

    async def ping(self, timeout_seconds: float) -> bool:
        return await ping_db(self._engine, timeout_seconds=timeout_seconds)


def get_db_pinger(request: Request) -> AsyncDbPinger:
    """FastAPI dependency returning the app-scoped PostgreSQL health checker."""
    pinger = getattr(request.app.state, "db_pinger", None)
    if not isinstance(pinger, AsyncDbPinger):
        raise RuntimeError("Database pinger is not initialized on app.state")
    return pinger
