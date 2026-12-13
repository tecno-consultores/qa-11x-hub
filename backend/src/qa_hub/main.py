# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""FastAPI application factory, exception handlers, OSHP middleware, and lifespan."""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator, Callable
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from dataclasses import dataclass

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from prometheus_fastapi_instrumentator import Instrumentator
from redis.asyncio import Redis
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from qa_hub import __version__
from qa_hub.api import audit, dashboard, health, ingest, repositories
from qa_hub.config import Settings, get_settings
from qa_hub.db.session import create_engine_and_sessionmaker
from qa_hub.domain.fleet_lock import FleetLockValidationError
from qa_hub.domain.sarif import SarifValidationError
from qa_hub.security.middleware import (
    OSHP_HEADERS,
    OshpHeadersMiddleware,
    build_validation_error_response,
)
from qa_hub.security.rbac import AuthorizationError
from qa_hub.security.sanitize import TokenRedactingFilter
from qa_hub.security.vault import VaultService
from qa_hub.services.auth_service import AuthenticationError
from qa_hub.services.idempotency import (
    AsyncCacheClient,
    IdempotencyConflictError,
    IdempotencyKeyError,
)
from qa_hub.services.ingest_service import AttestationRejectedError
from qa_hub.services.repo_service import DuplicateResourceError, ResourceNotFoundError

_EXCEPTION_STATUS_TABLE: tuple[tuple[type[Exception], int], ...] = (
    (AuthenticationError, 401),
    (AuthorizationError, 403),
    (ResourceNotFoundError, 404),
    (IdempotencyKeyError, 400),
    (IdempotencyConflictError, 409),
    (DuplicateResourceError, 409),
    (SarifValidationError, 422),
    (FleetLockValidationError, 422),
    (ValueError, 422),
)


@dataclass(frozen=True, slots=True)
class AppOverrides:
    """Optional dependency overrides for hermetic or integration tests."""

    settings: Settings | None = None
    session_factory: async_sessionmaker[AsyncSession] | None = None
    cache: AsyncCacheClient | None = None
    vault: VaultService | None = None


def _configure_logging(log_level: str) -> None:
    root_logger = logging.getLogger()
    root_logger.setLevel(log_level.upper())
    redactor = TokenRedactingFilter()
    for handler in root_logger.handlers:
        handler.addFilter(redactor)


def _error_json(
    status_code: int, detail: str, extra: dict[str, str] | None = None
) -> JSONResponse:
    content: dict[str, str] = {"detail": detail}
    if extra:
        content.update(extra)
    return JSONResponse(status_code=status_code, content=content, headers=OSHP_HEADERS)


def _make_status_handler(
    status_code: int,
) -> Callable[[Request, Exception], JSONResponse]:
    def _handler(_request: Request, exc: Exception) -> JSONResponse:
        return _error_json(status_code, str(exc))

    return _handler


def _handle_attestation_rejected(_request: Request, exc: Exception) -> JSONResponse:
    if isinstance(exc, AttestationRejectedError):
        return _error_json(422, exc.reason, {"signature_status": exc.status.value})
    return _error_json(422, str(exc))


def _make_validation_handler(
    is_production: bool,
) -> Callable[[Request, Exception], JSONResponse]:
    def _handler(_request: Request, exc: Exception) -> JSONResponse:
        if isinstance(exc, RequestValidationError):
            return build_validation_error_response(exc, is_production)
        return _error_json(422, str(exc))

    return _handler


def _register_exception_handlers(app: FastAPI, settings: Settings) -> None:
    for exc_type, status_code in _EXCEPTION_STATUS_TABLE:
        app.add_exception_handler(exc_type, _make_status_handler(status_code))
    app.add_exception_handler(AttestationRejectedError, _handle_attestation_rejected)
    app.add_exception_handler(
        RequestValidationError, _make_validation_handler(settings.is_production)
    )


def _bind_runtime_state(
    app_instance: FastAPI,
    settings: Settings,
    overrides: AppOverrides,
) -> tuple[AsyncEngine | None, Redis | None]:
    engine: AsyncEngine | None = None
    redis_client: Redis | None = None
    if overrides.session_factory is not None:
        app_instance.state.session_factory = overrides.session_factory
    else:
        engine, factory = create_engine_and_sessionmaker(settings.database_url)
        app_instance.state.session_factory = factory

    if overrides.cache is not None:
        app_instance.state.cache = overrides.cache
    else:
        redis_client = Redis.from_url(settings.redis_url, decode_responses=True)
        app_instance.state.cache = redis_client

    app_instance.state.vault = overrides.vault or VaultService.from_settings(settings)
    app_instance.state.settings = settings
    return engine, redis_client


def _make_lifespan(
    settings: Settings,
    overrides: AppOverrides,
) -> Callable[[FastAPI], AbstractAsyncContextManager[None]]:
    @asynccontextmanager
    async def _lifespan(app_instance: FastAPI) -> AsyncIterator[None]:
        engine, redis_client = _bind_runtime_state(app_instance, settings, overrides)
        try:
            yield
        finally:
            if redis_client is not None:
                await redis_client.aclose()
            if engine is not None:
                await engine.dispose()

    return _lifespan


def _instantiate_fastapi(
    docs_enabled: bool,
    lifespan: Callable[[FastAPI], AbstractAsyncContextManager[None]],
) -> FastAPI:
    return FastAPI(
        title="QA-11X Hub API",
        version=__version__,
        docs_url="/docs" if docs_enabled else None,
        redoc_url="/redoc" if docs_enabled else None,
        openapi_url="/openapi.json" if docs_enabled else None,
        lifespan=lifespan,
    )


def create_app(overrides: AppOverrides | None = None) -> FastAPI:
    """Create configured FastAPI application instance."""
    ov = overrides or AppOverrides()
    settings = ov.settings or get_settings()
    _configure_logging(settings.hub_log_level)

    application = _instantiate_fastapi(
        docs_enabled=not settings.is_production,
        lifespan=_make_lifespan(settings, ov),
    )
    application.add_middleware(OshpHeadersMiddleware)
    _register_exception_handlers(application, settings)

    application.include_router(health.router)
    application.include_router(repositories.router)
    application.include_router(ingest.router)
    application.include_router(dashboard.router)
    application.include_router(audit.router)

    Instrumentator().instrument(application).expose(
        application, include_in_schema=False
    )
    return application


app = create_app()
