# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""WORM audit ledger inspection and SHA-256 hash-chain verification routes."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from sqlalchemy.ext.asyncio import AsyncSession

from qa_hub.api.deps import get_auth_context, get_db_session
from qa_hub.schemas.dashboard import (
    AuditCheckpointOut,
    AuditLogEntryOut,
    ChainVerifyOut,
)
from qa_hub.security.rbac import AuthContext
from qa_hub.services.audit_service import (
    export_audit_checkpoint,
    list_audit_entries,
    verify_audit_chain,
)

router = APIRouter(prefix="/api/v1/audit-log", tags=["audit"])


@router.get("", response_model=list[AuditLogEntryOut])
async def get_audit_log(
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    session: AsyncSession = Depends(get_db_session),
    auth: AuthContext = Depends(get_auth_context),
) -> list[AuditLogEntryOut]:
    """List immutable WORM audit log entries for the authenticated tenant."""
    return await list_audit_entries(session, auth, limit=limit, offset=offset)


@router.get("/verify-chain", response_model=ChainVerifyOut)
async def get_verify_audit_chain(
    session: AsyncSession = Depends(get_db_session),
    auth: AuthContext = Depends(get_auth_context),
) -> ChainVerifyOut:
    """Recompute and verify SHA-256 hash-chain integrity across all tenant WORM entries."""
    return await verify_audit_chain(session, auth)


@router.get("/checkpoint", response_model=AuditCheckpointOut)
async def get_audit_checkpoint(
    session: AsyncSession = Depends(get_db_session),
    auth: AuthContext = Depends(get_auth_context),
) -> AuditCheckpointOut:
    """Export canonical SHA-256 WORM checkpoint for offline auditor verification."""
    return await export_audit_checkpoint(session, auth)
