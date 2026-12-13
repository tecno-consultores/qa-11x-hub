# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Bearer API token authentication via scoped PG17 SECURITY DEFINER lookup."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from qa_hub.db.session import apply_rls_tenant_context
from qa_hub.security.rbac import AuthContext, Role, hash_api_token


class AuthenticationError(ValueError):
    """Raised when Bearer credentials are missing, unknown, revoked, or expired."""


def _is_token_expired(expires_at: datetime | None, now: datetime) -> bool:
    if expires_at is None:
        return False
    aware = expires_at if expires_at.tzinfo else expires_at.replace(tzinfo=UTC)
    return aware <= now


def _validate_token_row(row: dict[str, Any] | None) -> dict[str, Any]:
    if row is None or not bool(row["tenant_active"]):
        raise AuthenticationError("Invalid or inactive API token")
    if row["revoked_at"] is not None:
        raise AuthenticationError("API token is revoked")
    if _is_token_expired(row["expires_at"], datetime.now(UTC)):
        raise AuthenticationError("API token is expired")
    return row


async def authenticate_bearer_token(
    session: AsyncSession,
    raw_token: str,
) -> AuthContext:
    """Resolve Bearer API token via SECURITY DEFINER function and pin RLS tenant."""
    cleaned = raw_token.strip()
    if len(cleaned) < 12:
        raise AuthenticationError("Invalid API token")

    token_digest = hash_api_token(cleaned)
    raw_row = (
        (
            await session.execute(
                text(
                    "SELECT token_id, tenant_id, tenant_slug, tenant_name, "
                    "tenant_active, role, label, revoked_at, expires_at "
                    "FROM resolve_api_token(:token_hash)"
                ),
                {"token_hash": token_digest},
            )
        )
        .mappings()
        .first()
    )
    row = _validate_token_row(dict(raw_row) if raw_row is not None else None)

    tenant_id = uuid.UUID(str(row["tenant_id"]))
    await apply_rls_tenant_context(session, tenant_id)
    return AuthContext(
        token_id=uuid.UUID(str(row["token_id"])),
        tenant_id=tenant_id,
        tenant_slug=str(row["tenant_slug"]),
        tenant_name=str(row["tenant_name"]),
        role=Role(str(row["role"])),
        actor_name=str(row["label"]),
    )
