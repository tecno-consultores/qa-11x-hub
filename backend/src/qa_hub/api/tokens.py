# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Minimal owner-scoped API token revocation endpoint."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Body, Depends
from fastapi.responses import JSONResponse
from sqlalchemy.ext.asyncio import AsyncSession

from qa_hub.api.deps import (
    MutationRequest,
    execute_idempotent,
    get_app_settings,
    get_auth_context,
    get_cache_client,
    get_db_session,
    require_idempotency_key,
)
from qa_hub.config import Settings
from qa_hub.schemas.tokens import TokenRevokeIn, TokenRevokeOut
from qa_hub.security.rbac import AuthContext
from qa_hub.services.auth_service import revoke_api_token
from qa_hub.services.idempotency import AsyncCacheClient

router = APIRouter(prefix="/api/v1/tokens", tags=["tokens"])


# api-parity-ignore: Owner API/CLI token revocation endpoint (non-browser admin flow)
@router.post("/{token_id}/revoke", response_model=TokenRevokeOut, status_code=200)
async def post_revoke_token(
    token_id: uuid.UUID,
    payload: TokenRevokeIn | None = Body(default=None),
    session: AsyncSession = Depends(get_db_session),
    auth: AuthContext = Depends(get_auth_context),
    idempotency_key: str = Depends(require_idempotency_key),
    cache: AsyncCacheClient = Depends(get_cache_client),
    settings: Settings = Depends(get_app_settings),
) -> JSONResponse:
    """Revoke an API token within the authenticated tenant (owner role + Idempotency-Key)."""
    body = payload or TokenRevokeIn()
    mutation = MutationRequest(
        endpoint=f"POST:/api/v1/tokens/{token_id}/revoke",
        idempotency_key=idempotency_key,
        request_payload=body.model_dump(mode="json"),
        success_status=200,
    )
    return await execute_idempotent(
        session=session,
        auth=auth,
        cache=cache,
        settings=settings,
        mutation=mutation,
        action=lambda: revoke_api_token(session, auth, token_id, body.reason),
    )
