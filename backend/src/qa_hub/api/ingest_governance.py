# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Ingestion routes for .qa-11x.json metadata, compliance manifests, and CI gate results."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Header
from fastapi.responses import JSONResponse
from sqlalchemy.ext.asyncio import AsyncSession

from qa_hub.api.deps import (
    MutationRequest,
    execute_idempotent,
    get_app_settings,
    get_cache_client,
    get_db_session,
    get_vault_service,
    require_idempotency_key,
    require_ingest_auth,
)
from qa_hub.config import Settings
from qa_hub.schemas.ingest import (
    CiGateIngestIn,
    CiGateIngestOut,
    ComplianceManifestIngestIn,
    ComplianceManifestIngestOut,
    MetadataIngestIn,
    MetadataIngestOut,
)
from qa_hub.security.rbac import AuthContext
from qa_hub.security.vault import VaultService
from qa_hub.services.governance_ingest_service import (
    GovernanceIngestContext,
    ingest_ci_gate,
    ingest_compliance_manifest,
    ingest_metadata,
)
from qa_hub.services.idempotency import AsyncCacheClient

router = APIRouter(prefix="/api/v1/ingest", tags=["ingest"])


# api-parity-ignore: M2M/CLI ingestion endpoint consumed by scripts/hub-ingest.sh
@router.post("/metadata", response_model=MetadataIngestOut, status_code=201)
async def post_ingest_metadata(
    payload: MetadataIngestIn,
    session: AsyncSession = Depends(get_db_session),
    auth: AuthContext = Depends(require_ingest_auth),
    idempotency_key: str = Depends(require_idempotency_key),
    cache: AsyncCacheClient = Depends(get_cache_client),
    settings: Settings = Depends(get_app_settings),
    vault: VaultService = Depends(get_vault_service),
) -> JSONResponse:
    """Update repository .qa-11x.json v3 posture (declared_tier, qa11x_version, stacks)."""
    ctx = GovernanceIngestContext(
        auth=auth, idempotency_key=idempotency_key, vault=vault
    )
    mutation = MutationRequest(
        endpoint="POST:/api/v1/ingest/metadata",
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
        action=lambda: ingest_metadata(session, ctx, payload),
    )


# api-parity-ignore: M2M/CLI ingestion endpoint consumed by scripts/hub-ingest.sh
@router.post(
    "/compliance-manifest", response_model=ComplianceManifestIngestOut, status_code=201
)
async def post_ingest_compliance_manifest(
    payload: ComplianceManifestIngestIn,
    session: AsyncSession = Depends(get_db_session),
    auth: AuthContext = Depends(require_ingest_auth),
    idempotency_key: str = Depends(require_idempotency_key),
    cosign_bundle_header: str | None = Header(
        default=None, alias="X-QA11X-Cosign-Bundle"
    ),
    cache: AsyncCacheClient = Depends(get_cache_client),
    settings: Settings = Depends(get_app_settings),
    vault: VaultService = Depends(get_vault_service),
) -> JSONResponse:
    """Ingest metadata-only bundle-manifest.json (schema_version 1, zero source code)."""
    ctx = GovernanceIngestContext(
        auth=auth,
        idempotency_key=idempotency_key,
        vault=vault,
        cosign_bundle_header=cosign_bundle_header,
    )
    req_data = payload.model_dump(mode="json")
    if cosign_bundle_header:
        req_data["_cosign_header"] = cosign_bundle_header
    mutation = MutationRequest(
        endpoint="POST:/api/v1/ingest/compliance-manifest",
        idempotency_key=idempotency_key,
        request_payload=req_data,
        success_status=201,
    )
    return await execute_idempotent(
        session=session,
        auth=auth,
        cache=cache,
        settings=settings,
        mutation=mutation,
        action=lambda: ingest_compliance_manifest(session, ctx, payload),
    )


# api-parity-ignore: M2M/CLI ingestion endpoint consumed by scripts/hub-ingest.sh
@router.post("/ci-gate", response_model=CiGateIngestOut, status_code=201)
async def post_ingest_ci_gate(
    payload: CiGateIngestIn,
    session: AsyncSession = Depends(get_db_session),
    auth: AuthContext = Depends(require_ingest_auth),
    idempotency_key: str = Depends(require_idempotency_key),
    cache: AsyncCacheClient = Depends(get_cache_client),
    settings: Settings = Depends(get_app_settings),
    vault: VaultService = Depends(get_vault_service),
) -> JSONResponse:
    """Record ci_gate_result.json (schema_version 1.0.0) from qa-11x-ci-adapters."""
    ctx = GovernanceIngestContext(
        auth=auth, idempotency_key=idempotency_key, vault=vault
    )
    mutation = MutationRequest(
        endpoint="POST:/api/v1/ingest/ci-gate",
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
        action=lambda: ingest_ci_gate(session, ctx, payload),
    )
