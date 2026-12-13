# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Idempotent tenant and API token bootstrapper for local evaluation & QA Compose."""

from __future__ import annotations

import asyncio
import os
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from qa_hub.db.session import apply_rls_tenant_context, create_engine_and_sessionmaker
from qa_hub.security.rbac import Role, hash_api_token, token_prefix


@dataclass(frozen=True, slots=True)
class _TokenSpec:
    tenant_id: uuid.UUID
    raw_token: str
    role: Role
    label: str


async def _ensure_tenant(session: AsyncSession, slug: str, name: str) -> uuid.UUID:
    existing = (
        await session.execute(
            text("SELECT id FROM tenants WHERE slug = :slug"),
            {"slug": slug},
        )
    ).scalar_one_or_none()
    if existing is not None:
        return uuid.UUID(str(existing))
    tenant_id = uuid.uuid4()
    await apply_rls_tenant_context(session, tenant_id)
    await session.execute(
        text(
            "INSERT INTO tenants (id, slug, name, is_active, created_at) "
            "VALUES (:id, :slug, :name, true, :created_at)"
        ),
        {
            "id": str(tenant_id),
            "slug": slug,
            "name": name,
            "created_at": datetime.now(UTC),
        },
    )
    return tenant_id


async def _ensure_token(session: AsyncSession, spec: _TokenSpec) -> None:
    cleaned = spec.raw_token.strip()
    if not cleaned:
        return
    digest = hash_api_token(cleaned)
    exists = (
        await session.execute(
            text("SELECT id FROM api_tokens WHERE token_hash = :h"),
            {"h": digest},
        )
    ).scalar_one_or_none()
    if exists is not None:
        return
    await session.execute(
        text(
            "INSERT INTO api_tokens "
            "(id, tenant_id, token_hash, token_prefix, role, label, created_at) "
            "VALUES (:id, :tid, :h, :prefix, :role, :label, :created_at)"
        ),
        {
            "id": str(uuid.uuid4()),
            "tid": str(spec.tenant_id),
            "h": digest,
            "prefix": token_prefix(cleaned),
            "role": spec.role.value,
            "label": spec.label,
            "created_at": datetime.now(UTC),
        },
    )


async def run_bootstrap() -> None:
    """Seed initial tenant and optional role tokens when HUB_BOOTSTRAP_TENANT_SLUG is set."""
    slug = os.environ.get("HUB_BOOTSTRAP_TENANT_SLUG", "").strip()
    if not slug:
        return
    name = os.environ.get("HUB_BOOTSTRAP_TENANT_NAME", slug).strip() or slug
    db_url = os.environ.get("MIGRATION_DATABASE_URL") or os.environ["DATABASE_URL"]
    engine, factory = create_engine_and_sessionmaker(db_url)
    try:
        async with factory() as session:
            tenant_id = await _ensure_tenant(session, slug, name)
            await apply_rls_tenant_context(session, tenant_id)
            specs = (
                _TokenSpec(
                    tenant_id,
                    os.environ.get("HUB_BOOTSTRAP_OWNER_TOKEN", ""),
                    Role.OWNER,
                    f"{slug}-owner",
                ),
                _TokenSpec(
                    tenant_id,
                    os.environ.get("HUB_BOOTSTRAP_AUDITOR_TOKEN", ""),
                    Role.AUDITOR,
                    f"{slug}-auditor",
                ),
                _TokenSpec(
                    tenant_id,
                    os.environ.get("HUB_BOOTSTRAP_INGESTOR_TOKEN", ""),
                    Role.INGESTOR,
                    f"{slug}-ingestor",
                ),
            )
            for spec in specs:
                await _ensure_token(session, spec)
            await session.commit()
    finally:
        await engine.dispose()


if __name__ == "__main__":
    asyncio.run(run_bootstrap())
