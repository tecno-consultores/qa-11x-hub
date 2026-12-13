# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Async SQLAlchemy session management with PG17 RLS after_begin tenant pinning."""

from __future__ import annotations

import uuid

from sqlalchemy import Connection, event, text
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.orm import Session, SessionTransaction


def create_engine_and_sessionmaker(
    database_url: str,
) -> tuple[AsyncEngine, async_sessionmaker[AsyncSession]]:
    """Build AsyncEngine and async_sessionmaker for runtime or test DB."""
    engine = create_async_engine(
        database_url,
        pool_pre_ping=True,
        future=True,
    )
    factory = async_sessionmaker(
        bind=engine,
        class_=AsyncSession,
        expire_on_commit=False,
        autoflush=False,
    )
    return engine, factory


async def apply_rls_tenant_context(
    session: AsyncSession,
    tenant_id: uuid.UUID | str | None,
) -> None:
    """Bind app.current_tenant_id into session.sync_session.info and active tx."""
    tid_str = str(tenant_id) if tenant_id else ""
    session.sync_session.info["tenant_id"] = tid_str
    await session.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, true)"),
        {"tid": tid_str},
    )


@event.listens_for(AsyncSession.sync_session_class, "after_begin")
def _reapply_rls_on_after_begin(
    session: Session,
    transaction: SessionTransaction,
    connection: Connection,
) -> None:
    """Re-apply SET LOCAL app.current_tenant_id on every new transaction."""
    _ = transaction
    tid = session.info.get("tenant_id")
    if tid:
        connection.execute(
            text("SELECT set_config('app.current_tenant_id', :tid, true)"),
            {"tid": str(tid)},
        )


@event.listens_for(AsyncSession.sync_session_class, "after_transaction_end")
def _clear_tx_worm_cache(
    session: Session,
    transaction: SessionTransaction,
) -> None:
    """Clear in-transaction WORM hash cache on top-level commit or rollback."""
    if transaction.parent is None:
        session.info.pop("_in_tx_worm_hashes", None)
