# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Bearer API token authentication and owner-scoped token revocation."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from qa_hub.db.models import ApiToken
from qa_hub.db.session import apply_rls_tenant_context
from qa_hub.schemas.tokens import TokenRevokeOut
from qa_hub.security.rbac import (
    ADMIN_ROLES,
    AuthContext,
    Role,
    assert_service_role,
    hash_api_token,
)
from qa_hub.security.sanitize import sanitize_text
from qa_hub.services.audit_service import AuditWriteInput, write_worm_audit
from qa_hub.services.repo_service import ResourceNotFoundError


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


async def revoke_api_token(
    session: AsyncSession,
    auth: AuthContext,
    token_id: uuid.UUID,
    reason: str | None = None,
) -> TokenRevokeOut:
    """Revoke a tenant-scoped API token (owner role only) with WORM audit logging."""
    assert_service_role(auth, ADMIN_ROLES)
    token_row = (
        await session.execute(
            select(ApiToken).where(
                ApiToken.id == token_id, ApiToken.tenant_id == auth.tenant_id
            )
        )
    ).scalar_one_or_none()
    if token_row is None:
        raise ResourceNotFoundError("API token not found")

    now = datetime.now(UTC)
    if token_row.revoked_at is None:
        token_row.revoked_at = now
    await session.flush()

    clean_reason = sanitize_text(reason, max_len=200) if reason else "owner-revoked"
    await write_worm_audit(
        session,
        auth,
        AuditWriteInput(
            resource_name=f"token:{token_row.token_prefix}",
            action="api_token.revoke",
            outcome="ALLOWED",
            details={
                "token_id": str(token_row.id),
                "role": token_row.role,
                "label": token_row.label,
                "reason": clean_reason,
            },
        ),
    )
    return TokenRevokeOut(
        token_id=token_row.id,
        token_prefix=token_row.token_prefix,
        role=token_row.role,
        label=token_row.label,
        revoked=True,
        revoked_at_utc=token_row.revoked_at,
    )
