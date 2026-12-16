# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Repository registration, posture listing, detail, and HMAC key rotation routes."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Query
from fastapi.responses import JSONResponse
from sqlalchemy.ext.asyncio import AsyncSession

from qa_hub.api.deps import (
    MutationRequest,
    execute_idempotent,
    get_app_settings,
    get_auth_context,
    get_cache_client,
    get_db_session,
    get_vault_service,
    require_idempotency_key,
)
from qa_hub.config import Settings
from qa_hub.schemas.repository import (
    CosignKeyUpdateIn,
    CosignKeyUpdateOut,
    HmacKeyRotateIn,
    HmacKeyRotateOut,
    RepositoryCreate,
    RepositoryDetailOut,
    RepositorySummaryOut,
)
from qa_hub.security.rbac import AuthContext
from qa_hub.security.vault import VaultService
from qa_hub.services.idempotency import AsyncCacheClient
from qa_hub.services.repo_service import (
    CosignKeyCommand,
    HmacRotateCommand,
    RepoListFilters,
    create_repository,
    get_repository_detail,
    list_repositories,
    rotate_repository_hmac_key,
    update_repository_cosign_key,
)

router = APIRouter(prefix="/api/v1/repositories", tags=["repositories"])


# api-parity-ignore: Owner API/CLI provisioning endpoint (non-browser admin flow)
@router.post("", response_model=RepositorySummaryOut, status_code=201)
async def post_repository(
    payload: RepositoryCreate,
    session: AsyncSession = Depends(get_db_session),
    auth: AuthContext = Depends(get_auth_context),
    idempotency_key: str = Depends(require_idempotency_key),
    cache: AsyncCacheClient = Depends(get_cache_client),
    settings: Settings = Depends(get_app_settings),
    vault: VaultService = Depends(get_vault_service),
) -> JSONResponse:
    """Create a tenant-scoped repository (owner role + Idempotency-Key)."""
    mutation = MutationRequest(
        endpoint="POST:/api/v1/repositories",
        idempotency_key=idempotency_key,
        request_payload=payload.model_dump(mode="json"),
        success_status=201,
    )
    return await execute_idempotent(
        session=session,
        auth=auth,
        cache=cache,
        settings=settings,
        mutation=mutation,
        action=lambda: create_repository(session, auth, payload, vault),
    )


@router.get("", response_model=list[RepositorySummaryOut])
async def get_repositories(
    tier: str | None = Query(default=None),
    verdict: str | None = Query(default=None),
    risk_level: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    session: AsyncSession = Depends(get_db_session),
    auth: AuthContext = Depends(get_auth_context),
    settings: Settings = Depends(get_app_settings),
) -> list[RepositorySummaryOut]:
    """List tenant repositories with consolidated posture metrics."""
    filters = RepoListFilters(
        tier=tier,
        verdict=verdict,
        risk_level=risk_level,
        limit=limit,
        offset=offset,
    )
    return await list_repositories(
        session, auth, settings.hub_latest_qa11x_version, filters
    )


@router.get("/{repo_id}", response_model=RepositoryDetailOut)
async def get_repository_by_id(
    repo_id: uuid.UUID,
    session: AsyncSession = Depends(get_db_session),
    auth: AuthContext = Depends(get_auth_context),
    settings: Settings = Depends(get_app_settings),
) -> RepositoryDetailOut:
    """Fetch repository detail with attestation and SARIF history."""
    return await get_repository_detail(
        session, auth, repo_id, settings.hub_latest_qa11x_version
    )


# api-parity-ignore: Owner API/CLI Vault HMAC key rotation endpoint (non-browser admin flow)
@router.post("/{repo_id}/hmac-key", response_model=HmacKeyRotateOut)
async def post_rotate_hmac_key(
    repo_id: uuid.UUID,
    payload: HmacKeyRotateIn,
    session: AsyncSession = Depends(get_db_session),
    auth: AuthContext = Depends(get_auth_context),
    idempotency_key: str = Depends(require_idempotency_key),
    cache: AsyncCacheClient = Depends(get_cache_client),
    settings: Settings = Depends(get_app_settings),
    vault: VaultService = Depends(get_vault_service),
) -> JSONResponse:
    """Set or rotate a repository's Vault-encrypted HMAC signing key."""
    mutation = MutationRequest(
        endpoint=f"POST:/api/v1/repositories/{repo_id}/hmac-key",
        idempotency_key=idempotency_key,
        request_payload=payload.model_dump(mode="json"),
        success_status=200,
    )
    cmd = HmacRotateCommand(repo_id=repo_id, raw_hmac_key=payload.hmac_key, vault=vault)
    return await execute_idempotent(
        session=session,
        auth=auth,
        cache=cache,
        settings=settings,
        mutation=mutation,
        action=lambda: rotate_repository_hmac_key(session, auth, cmd),
    )


# api-parity-ignore: Owner API/CLI Cosign public key registration endpoint (non-browser admin flow)
@router.post("/{repo_id}/cosign-key", response_model=CosignKeyUpdateOut)
async def post_update_cosign_key(
    repo_id: uuid.UUID,
    payload: CosignKeyUpdateIn,
    session: AsyncSession = Depends(get_db_session),
    auth: AuthContext = Depends(get_auth_context),
    idempotency_key: str = Depends(require_idempotency_key),
    cache: AsyncCacheClient = Depends(get_cache_client),
    settings: Settings = Depends(get_app_settings),
) -> JSONResponse:
    """Register or rotate a repository's Cosign PEM public key (rejects private keys)."""
    mutation = MutationRequest(
        endpoint=f"POST:/api/v1/repositories/{repo_id}/cosign-key",
        idempotency_key=idempotency_key,
        request_payload=payload.model_dump(mode="json"),
        success_status=200,
    )
    cmd = CosignKeyCommand(
        repo_id=repo_id, raw_public_key_pem=payload.cosign_public_key_pem
    )
    return await execute_idempotent(
        session=session,
        auth=auth,
        cache=cache,
        settings=settings,
        mutation=mutation,
        action=lambda: update_repository_cosign_key(session, auth, cmd),
    )
