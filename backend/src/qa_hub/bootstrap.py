# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Idempotent tenant/token bootstrapper and admin CLI token revocation for QA-11X Hub."""

from __future__ import annotations

import argparse
import asyncio
import os
import sys
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from qa_hub.db.session import apply_rls_tenant_context, create_engine_and_sessionmaker
from qa_hub.security.rbac import AuthContext, Role, hash_api_token, token_prefix
from qa_hub.services.auth_service import revoke_api_token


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


async def run_revoke_token_cli(
    tenant_slug: str,
    token_id: uuid.UUID,
    reason: str | None = None,
) -> None:
    """Revoke a tenant API token from the local admin CLI with WORM audit logging."""
    db_url = os.environ.get("MIGRATION_DATABASE_URL") or os.environ["DATABASE_URL"]
    engine, factory = create_engine_and_sessionmaker(db_url)
    try:
        async with factory() as session:
            row = (
                (
                    await session.execute(
                        text("SELECT id, name FROM tenants WHERE slug = :slug"),
                        {"slug": tenant_slug},
                    )
                )
                .mappings()
                .first()
            )
            if row is None:
                raise LookupError(f"Tenant '{tenant_slug}' not found")
            tenant_id = uuid.UUID(str(row["id"]))
            await apply_rls_tenant_context(session, tenant_id)
            cli_auth = AuthContext(
                token_id=token_id,
                tenant_id=tenant_id,
                tenant_slug=tenant_slug,
                tenant_name=str(row["name"]),
                role=Role.OWNER,
                actor_name="admin-cli",
            )
            result = await revoke_api_token(session, cli_auth, token_id, reason)
            await session.commit()
            print(
                f"Revoked token {result.token_id} (prefix={result.token_prefix}, role={result.role})"
            )
    finally:
        await engine.dispose()


def _parse_cli(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="qa_hub.bootstrap")
    sub = parser.add_subparsers(dest="command")
    rev = sub.add_parser("revoke-token", help="Revoke an API token by UUID")
    rev.add_argument("--tenant-slug", required=True)
    rev.add_argument("--token-id", required=True)
    rev.add_argument("--reason", default="admin-cli-revoke")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> None:
    """Dispatch default idempotent bootstrap or admin token revocation subcommand."""
    args = _parse_cli(argv if argv is not None else sys.argv[1:])
    if args.command == "revoke-token":
        asyncio.run(
            run_revoke_token_cli(
                args.tenant_slug, uuid.UUID(args.token_id), args.reason
            )
        )
        return
    asyncio.run(run_bootstrap())


if __name__ == "__main__":
    main()
