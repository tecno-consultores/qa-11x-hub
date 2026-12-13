# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Unauthenticated healthcheck endpoint verifying live PG17 and KeyDB connectivity."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from fastapi.responses import JSONResponse
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from qa_hub import __version__
from qa_hub.api.deps import get_cache_client, get_db_session
from qa_hub.schemas.common import HealthResponse
from qa_hub.services.idempotency import AsyncCacheClient

router = APIRouter(tags=["health"])


async def _check_database(session: AsyncSession) -> str:
    try:
        await session.execute(text("SELECT 1"))
    except Exception:
        return "error"
    return "ok"


async def _check_keydb(cache: AsyncCacheClient) -> str:
    try:
        pong = await cache.ping()
    except Exception:
        return "error"
    return "ok" if pong else "error"


@router.get("/health", response_model=HealthResponse)
async def health_check(
    session: AsyncSession = Depends(get_db_session),
    cache: AsyncCacheClient = Depends(get_cache_client),
) -> JSONResponse:
    """Verify PostgreSQL 17 and KeyDB liveness without requiring authentication."""
    db_status = await _check_database(session)
    keydb_status = await _check_keydb(cache)
    healthy = db_status == "ok" and keydb_status == "ok"
    payload = HealthResponse(
        status="healthy" if healthy else "degraded",
        service="qa-11x-hub",
        version=__version__,
        database=db_status,
        keydb=keydb_status,
    )
    return JSONResponse(
        status_code=200 if healthy else 503,
        content=payload.model_dump(mode="json"),
    )
