# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""FastAPI dependency injectors, KeyDB rate limiting, and atomic idempotent mutation helper."""

from __future__ import annotations

import ipaddress
from collections.abc import AsyncIterator, Awaitable, Callable
from dataclasses import dataclass
from typing import Any

from fastapi import Depends, Header, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession

from qa_hub.config import Settings
from qa_hub.security.rbac import AuthContext
from qa_hub.security.vault import VaultService
from qa_hub.services.auth_service import AuthenticationError, authenticate_bearer_token
from qa_hub.services.idempotency import (
    AsyncCacheClient,
    IdempotencyGuard,
    IdempotencyOutcome,
    IdempotencyScope,
    compute_request_hash,
    validate_idempotency_key,
)
from qa_hub.services.rate_limit import (
    check_auth_failure_limit,
    enforce_ingest_rate_limit,
    record_auth_failure,
)


def get_app_settings(request: Request) -> Settings:
    """Return Settings bound to FastAPI application state."""
    settings: Settings = request.app.state.settings
    return settings


def get_vault_service(request: Request) -> VaultService:
    """Return VaultService bound to FastAPI application state."""
    vault: VaultService = request.app.state.vault
    return vault


def get_cache_client(request: Request) -> AsyncCacheClient:
    """Return KeyDB async client bound to FastAPI application state."""
    cache: AsyncCacheClient = request.app.state.cache
    return cache


async def get_db_session(request: Request) -> AsyncIterator[AsyncSession]:
    """Yield one AsyncSession per request with clean rollback on failure."""
    factory = request.app.state.session_factory
    async with factory() as session:
        try:
            yield session
        except Exception:
            await session.rollback()
            raise


def _extract_bearer_token(authorization: str | None) -> str:
    if not authorization:
        raise AuthenticationError("Authorization Bearer token is required")
    parts = authorization.split(" ", 1)
    if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
        raise AuthenticationError("Invalid Authorization header format")
    return parts[1].strip()


TrustedNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network
TrustedAddress = ipaddress.IPv4Address | ipaddress.IPv6Address


def _peer_host(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def _parse_ip(raw: str) -> TrustedAddress | None:
    try:
        return ipaddress.ip_address(raw.strip())
    except ValueError:
        return None


def _parse_network(raw: str) -> TrustedNetwork | None:
    token = raw.strip()
    if token in ("", "*"):
        return None
    try:
        return ipaddress.ip_network(token, strict=False)
    except ValueError:
        return None


def _parse_trusted_networks(raw_csv: str) -> tuple[TrustedNetwork, ...]:
    networks: list[TrustedNetwork] = []
    for item in raw_csv.split(","):
        net = _parse_network(item)
        if net is not None:
            networks.append(net)
    return tuple(networks)


def _is_trusted_ip(addr: TrustedAddress, networks: tuple[TrustedNetwork, ...]) -> bool:
    return any(addr in net for net in networks)


def _parse_forwarded_ips(raw_header: str) -> list[TrustedAddress]:
    parsed: list[TrustedAddress] = []
    for part in raw_header.split(","):
        addr = _parse_ip(part)
        if addr is not None:
            parsed.append(addr)
    return parsed


def _extract_forwarded_ip(
    raw_header: str,
    networks: tuple[TrustedNetwork, ...],
    fallback: str,
) -> str:
    valid = _parse_forwarded_ips(raw_header)
    for addr in reversed(valid):
        if not _is_trusted_ip(addr, networks):
            return str(addr)
    return str(valid[0]) if valid else fallback


def _resolve_client_id(request: Request, settings: Settings) -> str:
    peer = _peer_host(request)
    forwarded = request.headers.get("x-forwarded-for", "")
    peer_ip = _parse_ip(peer) if forwarded else None
    if peer_ip is None:
        return peer
    networks = _parse_trusted_networks(settings.hub_forwarded_allow_ips)
    if not _is_trusted_ip(peer_ip, networks):
        return peer
    return _extract_forwarded_ip(forwarded, networks, peer)


async def get_auth_context(
    request: Request,
    session: AsyncSession = Depends(get_db_session),
    authorization: str | None = Header(default=None),
    cache: AsyncCacheClient = Depends(get_cache_client),
    settings: Settings = Depends(get_app_settings),
) -> AuthContext:
    """Authenticate Bearer API token with KeyDB 401 rate-limiting and RLS tenant pinning."""
    client_id = _resolve_client_id(request, settings)
    await check_auth_failure_limit(cache, client_id, settings)
    try:
        raw_token = _extract_bearer_token(authorization)
        return await authenticate_bearer_token(session, raw_token)
    except AuthenticationError:
        await record_auth_failure(cache, client_id, settings)
        raise


async def require_ingest_auth(
    auth: AuthContext = Depends(get_auth_context),
    cache: AsyncCacheClient = Depends(get_cache_client),
    settings: Settings = Depends(get_app_settings),
) -> AuthContext:
    """Authenticate caller and enforce per-tenant KeyDB rate limit on /api/v1/ingest/*."""
    await enforce_ingest_rate_limit(cache, auth.tenant_id, settings)
    return auth


def require_idempotency_key(
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
) -> str:
    """Validate mandatory Idempotency-Key header on mutating endpoints."""
    return validate_idempotency_key(idempotency_key)


@dataclass(frozen=True, slots=True)
class MutationRequest:
    """Parameters for executing an atomic idempotent mutation."""

    endpoint: str
    idempotency_key: str
    request_payload: Any
    success_status: int


async def execute_idempotent(
    session: AsyncSession,
    auth: AuthContext,
    cache: AsyncCacheClient,
    settings: Settings,
    mutation: MutationRequest,
    action: Callable[[], Awaitable[BaseModel]],
) -> JSONResponse:
    """Run an atomic idempotent mutation backed by KeyDB + PG17."""
    guard = IdempotencyGuard(
        cache=cache,
        ttl_seconds=settings.idempotency_ttl_seconds,
        lock_seconds=settings.idempotency_lock_seconds,
    )
    scope = IdempotencyScope(
        tenant_id=auth.tenant_id,
        endpoint=mutation.endpoint,
        key=mutation.idempotency_key,
        request_hash=compute_request_hash(mutation.request_payload),
    )
    check = await guard.begin(session, scope)
    if check.replayed and check.response_body is not None:
        return JSONResponse(
            status_code=200,
            content=check.response_body,
            headers={"X-Idempotency-Replayed": "true"},
        )

    try:
        result_model = await action()
        body = result_model.model_dump(mode="json")
        await guard.commit_result(
            session,
            scope,
            IdempotencyOutcome(status_code=mutation.success_status, response_body=body),
        )
        await session.commit()
    except Exception:
        await guard.release_lock(scope)
        raise

    return JSONResponse(status_code=mutation.success_status, content=body)
