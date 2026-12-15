# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Append-only WORM audit ledger with advisory lock serialization and SHA-256 chain verification."""

from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from qa_hub.db.models import AuditLogWorm
from qa_hub.schemas.dashboard import (
    AuditCheckpointOut,
    AuditLogEntryOut,
    ChainVerifyOut,
)
from qa_hub.security.rbac import READ_ROLES, AuthContext, assert_service_role
from qa_hub.security.sanitize import is_raw_uuid, sanitize_text

GENESIS_HASH = "0" * 64


@dataclass(frozen=True, slots=True)
class AuditWriteInput:
    """Structured WORM audit record input (keeps function arity <= 4)."""

    resource_name: str
    action: str
    outcome: str
    details: dict[str, Any]


def _format_utc(dt: datetime) -> str:
    aware = dt if dt.tzinfo else dt.replace(tzinfo=UTC)
    return aware.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def compute_worm_entry_hash(
    entry_fields: dict[str, Any],
) -> str:
    """Compute canonical SHA-256 digest without default=str (catches unserialized types)."""
    canonical = json.dumps(
        entry_fields,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _hash_payload_from_values(
    entry_id: uuid.UUID,
    tenant_id: uuid.UUID,
    meta: dict[str, Any],
) -> dict[str, Any]:
    return {
        "id": str(entry_id),
        "tenant_id": str(tenant_id),
        "actor_name": meta["actor_name"],
        "actor_role": meta["actor_role"],
        "resource_name": meta["resource_name"],
        "action": meta["action"],
        "outcome": meta["outcome"],
        "details": meta["details"],
        "prev_hash": meta["prev_hash"],
        "created_at": meta["created_at"],
    }


async def _fetch_latest_hash(session: AsyncSession, tenant_id: uuid.UUID) -> str:
    tx_hashes: dict[str, str] = session.sync_session.info.setdefault(
        "_in_tx_worm_hashes", {}
    )
    cached = tx_hashes.get(str(tenant_id))
    if cached:
        return cached
    stmt = (
        select(AuditLogWorm.entry_hash)
        .where(AuditLogWorm.tenant_id == tenant_id)
        .order_by(AuditLogWorm.seq_num.desc())
        .limit(1)
    )
    latest = (await session.execute(stmt)).scalar_one_or_none()
    return str(latest) if latest else GENESIS_HASH


async def write_worm_audit(
    session: AsyncSession,
    auth: AuthContext,
    payload: AuditWriteInput,
) -> AuditLogWorm:
    """Append a serialized SHA-256 chained audit record into audit_log_worm."""
    clean_actor = sanitize_text(auth.actor_name, max_len=120)
    clean_resource = sanitize_text(payload.resource_name, max_len=180)
    if not clean_actor or is_raw_uuid(clean_actor):
        raise ValueError("WORM actor_name must be a human-readable identifier")
    if not clean_resource or is_raw_uuid(clean_resource):
        raise ValueError("WORM resource_name must be a human-readable identifier")

    await session.execute(
        text("SELECT pg_advisory_xact_lock(hashtext(:lock_key))"),
        {"lock_key": f"worm:{auth.tenant_id}"},
    )
    prev_hash = await _fetch_latest_hash(session, auth.tenant_id)
    entry_id = uuid.uuid4()
    created_at = datetime.now(UTC)
    hash_input = _hash_payload_from_values(
        entry_id=entry_id,
        tenant_id=auth.tenant_id,
        meta={
            "actor_name": clean_actor,
            "actor_role": auth.role.value,
            "resource_name": clean_resource,
            "action": sanitize_text(payload.action, max_len=64),
            "outcome": sanitize_text(payload.outcome, max_len=32),
            "details": payload.details,
            "prev_hash": prev_hash,
            "created_at": _format_utc(created_at),
        },
    )
    entry_hash = compute_worm_entry_hash(hash_input)
    row = AuditLogWorm(
        id=entry_id,
        tenant_id=auth.tenant_id,
        actor_name=hash_input["actor_name"],
        actor_role=hash_input["actor_role"],
        resource_name=hash_input["resource_name"],
        action=hash_input["action"],
        outcome=hash_input["outcome"],
        details=payload.details,
        prev_hash=prev_hash,
        entry_hash=entry_hash,
        created_at=created_at,
    )
    session.add(row)
    tx_hashes: dict[str, str] = session.sync_session.info.setdefault(
        "_in_tx_worm_hashes", {}
    )
    tx_hashes[str(auth.tenant_id)] = entry_hash
    await session.flush()
    return row


async def list_audit_entries(
    session: AsyncSession,
    auth: AuthContext,
    limit: int = 50,
    offset: int = 0,
) -> list[AuditLogEntryOut]:
    """Return paginated WORM audit trail entries for the authenticated tenant."""
    assert_service_role(auth, READ_ROLES)
    safe_limit = max(1, min(limit, 100))
    safe_offset = max(0, offset)
    stmt = (
        select(AuditLogWorm)
        .where(AuditLogWorm.tenant_id == auth.tenant_id)
        .order_by(AuditLogWorm.seq_num.desc())
        .limit(safe_limit)
        .offset(safe_offset)
    )
    rows = (await session.execute(stmt)).scalars().all()
    return [AuditLogEntryOut.model_validate(row) for row in rows]


def _verify_single_entry(row: AuditLogWorm, expected_prev: str) -> str | None:
    if row.prev_hash != expected_prev:
        return "prev_hash chain link mismatch"
    hash_input = _hash_payload_from_values(
        entry_id=row.id,
        tenant_id=row.tenant_id,
        meta={
            "actor_name": row.actor_name,
            "actor_role": row.actor_role,
            "resource_name": row.resource_name,
            "action": row.action,
            "outcome": row.outcome,
            "details": row.details,
            "prev_hash": row.prev_hash,
            "created_at": _format_utc(row.created_at),
        },
    )
    recomputed = compute_worm_entry_hash(hash_input)
    if recomputed != row.entry_hash:
        return "entry_hash digest mismatch (tampered payload)"
    return None


async def verify_audit_chain(
    session: AsyncSession,
    auth: AuthContext,
) -> ChainVerifyOut:
    """Recompute and certify full SHA-256 WORM hash-chain integrity for tenant."""
    assert_service_role(auth, READ_ROLES)
    stmt = (
        select(AuditLogWorm)
        .where(AuditLogWorm.tenant_id == auth.tenant_id)
        .order_by(AuditLogWorm.seq_num.asc())
    )
    rows = (await session.execute(stmt)).scalars().all()
    expected_prev = GENESIS_HASH
    checked = 0
    latest_seq = 0
    latest_hash: str | None = None
    for row in rows:
        checked += 1
        err = _verify_single_entry(row, expected_prev)
        if err is not None:
            return ChainVerifyOut(
                valid=False,
                checked_entries=checked,
                latest_seq_num=latest_seq,
                latest_hash=latest_hash,
                broken_seq_num=row.seq_num,
                reason=err,
            )
        expected_prev = row.entry_hash
        latest_seq = row.seq_num
        latest_hash = row.entry_hash
    return ChainVerifyOut(
        valid=True,
        checked_entries=checked,
        latest_seq_num=latest_seq,
        latest_hash=latest_hash,
        broken_seq_num=None,
        reason=None,
    )


def compute_checkpoint_digest(checkpoint_fields: dict[str, Any]) -> str:
    """Compute canonical SHA-256 digest over deterministic WORM checkpoint fields."""
    return compute_worm_entry_hash(checkpoint_fields)


async def export_audit_checkpoint(
    session: AsyncSession,
    auth: AuthContext,
) -> AuditCheckpointOut:
    """Export a verifiable tenant-scoped WORM ledger checkpoint for offline audit."""
    chain = await verify_audit_chain(session, auth)
    latest_hash = chain.latest_hash or GENESIS_HASH
    checkpoint_payload: dict[str, Any] = {
        "schema_version": "1.0.0",
        "tenant_id": str(auth.tenant_id),
        "valid": chain.valid,
        "seq_num": chain.latest_seq_num,
        "entry_count": chain.checked_entries,
        "latest_hash": latest_hash,
    }
    return AuditCheckpointOut(
        schema_version="1.0.0",
        tenant_id=auth.tenant_id,
        valid=chain.valid,
        seq_num=chain.latest_seq_num,
        entry_count=chain.checked_entries,
        latest_hash=latest_hash,
        checkpoint_sha256=compute_checkpoint_digest(checkpoint_payload),
        generated_at_utc=_format_utc(datetime.now(UTC)),
    )
