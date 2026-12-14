# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""KeyDB fixed-window rate limiting for 401 auth failures and /api/v1/ingest/*."""

from __future__ import annotations

import uuid

from qa_hub.config import Settings
from qa_hub.services.idempotency import AsyncCacheClient


class RateLimitExceededError(ValueError):
    """Raised with HTTP 429 when KeyDB rate-limit thresholds are exceeded."""

    def __init__(self, message: str, retry_after: int) -> None:
        super().__init__(message)
        self.retry_after = max(1, retry_after)


def _decode_int(raw: str | bytes | None) -> int:
    if raw is None:
        return 0
    text = raw.decode("utf-8") if isinstance(raw, bytes) else raw
    try:
        return int(text)
    except ValueError:
        return 0


async def _increment_window(
    cache: AsyncCacheClient,
    key: str,
    window_seconds: int,
) -> int:
    count = int(await cache.incr(key))
    if count == 1:
        await cache.expire(key, window_seconds)
    return count


async def check_auth_failure_limit(
    cache: AsyncCacheClient,
    client_id: str,
    settings: Settings,
) -> None:
    """Block clients that already exceeded the 401 authentication failure budget."""
    key = f"rl:auth401:{client_id}"
    current = _decode_int(await cache.get(key))
    if current >= settings.hub_rate_limit_auth_fail_max:
        raise RateLimitExceededError(
            "Too many authentication failures; retry later",
            retry_after=settings.hub_rate_limit_auth_fail_window_seconds,
        )


async def record_auth_failure(
    cache: AsyncCacheClient,
    client_id: str,
    settings: Settings,
) -> None:
    """Increment 401 failure counter in KeyDB and raise 429 once limit is breached."""
    key = f"rl:auth401:{client_id}"
    count = await _increment_window(
        cache, key, settings.hub_rate_limit_auth_fail_window_seconds
    )
    if count > settings.hub_rate_limit_auth_fail_max:
        raise RateLimitExceededError(
            "Too many authentication failures; retry later",
            retry_after=settings.hub_rate_limit_auth_fail_window_seconds,
        )


async def enforce_ingest_rate_limit(
    cache: AsyncCacheClient,
    tenant_id: uuid.UUID,
    settings: Settings,
) -> None:
    """Enforce per-tenant KeyDB rate limit on /api/v1/ingest/* endpoints."""
    key = f"rl:ingest:{tenant_id}"
    count = await _increment_window(
        cache, key, settings.hub_rate_limit_ingest_window_seconds
    )
    if count > settings.hub_rate_limit_ingest_max:
        raise RateLimitExceededError(
            "Ingestion rate limit exceeded; retry later",
            retry_after=settings.hub_rate_limit_ingest_window_seconds,
        )
