# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Atomic Idempotency-Key coordination backed by KeyDB SET NX EX and PG17 uniqueness."""

from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import dataclass
from typing import Any, Protocol

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from qa_hub.db.models import IdempotencyRecord
from qa_hub.security.sanitize import sanitize_text


class AsyncCacheClient(Protocol):
    """Minimal async KeyDB/Redis client contract for atomic idempotency."""

    async def get(self, name: str) -> str | bytes | None: ...

    async def set(
        self,
        name: str,
        value: str,
        ex: int | None = None,
        nx: bool = False,
    ) -> object: ...

    async def delete(self, *names: str) -> object: ...

    async def incr(self, name: str) -> int: ...

    async def expire(self, name: str, time: int) -> object: ...

    async def ping(self) -> object: ...


class IdempotencyConflictError(ValueError):
    """Raised when an Idempotency-Key is reused with a different payload or concurrent lock."""


class IdempotencyKeyError(ValueError):
    """Raised when Idempotency-Key header is missing or malformed."""


@dataclass(frozen=True, slots=True)
class IdempotencyScope:
    """Scoped identifier for an atomic idempotent mutation."""

    tenant_id: uuid.UUID
    endpoint: str
    key: str
    request_hash: str


@dataclass(frozen=True, slots=True)
class IdempotencyOutcome:
    """Persisted response envelope for an idempotent mutation."""

    status_code: int
    response_body: dict[str, Any]


@dataclass(frozen=True, slots=True)
class IdempotencyCheckResult:
    """Outcome of pre-execution idempotency lookup."""

    replayed: bool
    status_code: int | None
    response_body: dict[str, Any] | None


def validate_idempotency_key(raw_key: str | None) -> str:
    """Validate required Idempotency-Key header value."""
    if not raw_key:
        raise IdempotencyKeyError("Idempotency-Key header is required")
    cleaned = sanitize_text(raw_key, max_len=128)
    if len(cleaned) < 8 or " " in cleaned:
        raise IdempotencyKeyError("Idempotency-Key must be 8-128 non-whitespace chars")
    return cleaned


def compute_request_hash(payload: Any) -> str:
    """Compute canonical SHA-256 digest of a JSON-serializable request body."""
    canonical = json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _cache_keys(scope: IdempotencyScope) -> tuple[str, str]:
    base = f"idemp:{scope.tenant_id}:{scope.endpoint}:{scope.key}"
    return f"{base}:lock", f"{base}:resp"


def _decode_cached_record(raw: str | bytes | None) -> dict[str, Any] | None:
    if raw is None:
        return None
    text_val = raw.decode("utf-8") if isinstance(raw, bytes) else raw
    parsed = json.loads(text_val)
    return parsed if isinstance(parsed, dict) else None


def _evaluate_existing(
    existing_hash: str,
    scope: IdempotencyScope,
    response_body: dict[str, Any],
) -> IdempotencyCheckResult:
    if existing_hash != scope.request_hash:
        raise IdempotencyConflictError(
            "Idempotency-Key already used with a different request payload"
        )
    return IdempotencyCheckResult(
        replayed=True,
        status_code=200,
        response_body=response_body,
    )


async def _lookup_pg_record(
    session: AsyncSession,
    scope: IdempotencyScope,
) -> IdempotencyRecord | None:
    stmt = select(IdempotencyRecord).where(
        IdempotencyRecord.tenant_id == scope.tenant_id,
        IdempotencyRecord.endpoint == scope.endpoint,
        IdempotencyRecord.idempotency_key == scope.key,
    )
    return (await session.execute(stmt)).scalar_one_or_none()


class IdempotencyGuard:
    """Two-tier atomic idempotency coordinator (KeyDB SET NX EX + PG17)."""

    def __init__(
        self,
        cache: AsyncCacheClient,
        ttl_seconds: int = 86_400,
        lock_seconds: int = 30,
    ) -> None:
        self._cache = cache
        self._ttl_seconds = ttl_seconds
        self._lock_seconds = lock_seconds

    async def begin(
        self,
        session: AsyncSession,
        scope: IdempotencyScope,
    ) -> IdempotencyCheckResult:
        """Check cache/PG17 for replay or conflict, else acquire atomic KeyDB lock."""
        lock_key, resp_key = _cache_keys(scope)
        cached = _decode_cached_record(await self._cache.get(resp_key))
        if cached is not None:
            return _evaluate_existing(
                str(cached["request_hash"]), scope, dict(cached["response_body"])
            )

        existing = await _lookup_pg_record(session, scope)
        if existing is not None:
            return _evaluate_existing(
                existing.request_hash, scope, dict(existing.response_body)
            )

        acquired = await self._cache.set(
            lock_key, scope.request_hash, ex=self._lock_seconds, nx=True
        )
        if not acquired:
            raise IdempotencyConflictError(
                "Concurrent mutation with the same Idempotency-Key is in progress"
            )
        return IdempotencyCheckResult(
            replayed=False, status_code=None, response_body=None
        )

    async def commit_result(
        self,
        session: AsyncSession,
        scope: IdempotencyScope,
        outcome: IdempotencyOutcome,
    ) -> None:
        """Persist idempotency record in PG17, cache in KeyDB, and release lock."""
        record = IdempotencyRecord(
            id=uuid.uuid4(),
            tenant_id=scope.tenant_id,
            endpoint=scope.endpoint,
            idempotency_key=scope.key,
            request_hash=scope.request_hash,
            status_code=outcome.status_code,
            response_body=outcome.response_body,
        )
        session.add(record)
        await session.flush()
        lock_key, resp_key = _cache_keys(scope)
        cache_payload = json.dumps(
            {
                "request_hash": scope.request_hash,
                "status_code": outcome.status_code,
                "response_body": outcome.response_body,
            },
            separators=(",", ":"),
        )
        await self._cache.set(resp_key, cache_payload, ex=self._ttl_seconds)
        await self._cache.delete(lock_key)

    async def release_lock(self, scope: IdempotencyScope) -> None:
        """Release in-flight KeyDB lock when an operation fails or is rejected."""
        lock_key, _ = _cache_keys(scope)
        await self._cache.delete(lock_key)
