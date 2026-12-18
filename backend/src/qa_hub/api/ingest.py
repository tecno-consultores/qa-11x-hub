# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Ingestion API routes for signed attestations, SARIF v2.1.0, and fleet.lock.json."""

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
    AttestationIngestIn,
    AttestationIngestOut,
    FleetLockIngestIn,
    FleetLockIngestOut,
    SarifIngestIn,
    SarifIngestOut,
)
from qa_hub.security.rbac import AuthContext
from qa_hub.security.vault import VaultService
from qa_hub.services.idempotency import AsyncCacheClient
from qa_hub.services.ingest_service import (
    IngestContext,
    ingest_attestation,
    ingest_fleet_lock,
    ingest_sarif,
)

router = APIRouter(prefix="/api/v1/ingest", tags=["ingest"])


# api-parity-ignore: M2M/CLI ingestion endpoint consumed by scripts/hub-ingest.sh
@router.post("/attestation", response_model=AttestationIngestOut, status_code=201)
async def post_ingest_attestation(
    payload: AttestationIngestIn,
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
    """Ingest and cryptographically verify pr_verdict_attestation.json."""
    ctx = IngestContext(
        auth=auth,
        idempotency_key=idempotency_key,
        vault=vault,
        max_sarif_bytes=settings.hub_max_sarif_bytes,
        cosign_bundle_header=cosign_bundle_header,
    )
    req_data = payload.model_dump(mode="json")
    if cosign_bundle_header:
        req_data["_cosign_header"] = cosign_bundle_header
    mutation = MutationRequest(
        endpoint="POST:/api/v1/ingest/attestation",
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
        action=lambda: ingest_attestation(session, ctx, payload),
    )


# api-parity-ignore: M2M/CLI ingestion endpoint consumed by scripts/hub-ingest.sh
@router.post("/sarif", response_model=SarifIngestOut, status_code=201)
async def post_ingest_sarif(
    payload: SarifIngestIn,
    session: AsyncSession = Depends(get_db_session),
    auth: AuthContext = Depends(require_ingest_auth),
    idempotency_key: str = Depends(require_idempotency_key),
    cache: AsyncCacheClient = Depends(get_cache_client),
    settings: Settings = Depends(get_app_settings),
    vault: VaultService = Depends(get_vault_service),
) -> JSONResponse:
    """Ingest and aggregate a SARIF v2.1.0 report without storing source code."""
    ctx = IngestContext(
        auth=auth,
        idempotency_key=idempotency_key,
        vault=vault,
        max_sarif_bytes=settings.hub_max_sarif_bytes,
    )
    mutation = MutationRequest(
        endpoint="POST:/api/v1/ingest/sarif",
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
        action=lambda: ingest_sarif(session, ctx, payload),
    )


# api-parity-ignore: M2M/CLI ingestion endpoint consumed by scripts/hub-ingest.sh
@router.post("/fleet-lock", response_model=FleetLockIngestOut, status_code=201)
async def post_ingest_fleet_lock(
    payload: FleetLockIngestIn,
    session: AsyncSession = Depends(get_db_session),
    auth: AuthContext = Depends(require_ingest_auth),
    idempotency_key: str = Depends(require_idempotency_key),
    cosign_bundle_header: str | None = Header(
        default=None, alias="X-QA11X-Cosign-Bundle"
    ),
    fleet_hmac_header: str | None = Header(default=None, alias="X-QA11X-Fleet-Hmac"),
    cache: AsyncCacheClient = Depends(get_cache_client),
    settings: Settings = Depends(get_app_settings),
    vault: VaultService = Depends(get_vault_service),
) -> JSONResponse:
    """Register fleet.lock.json and recalculate repository container drift."""
    ctx = IngestContext(
        auth=auth,
        idempotency_key=idempotency_key,
        vault=vault,
        max_sarif_bytes=settings.hub_max_sarif_bytes,
        cosign_bundle_header=cosign_bundle_header,
        fleet_hmac_header=fleet_hmac_header,
        fleet_signing_key=settings.fleet_signing_key.strip() or None,
    )
    req_data = payload.model_dump(mode="json")
    if cosign_bundle_header:
        req_data["_cosign_header"] = cosign_bundle_header
    if fleet_hmac_header is not None:
        req_data["_fleet_hmac_header"] = fleet_hmac_header
    mutation = MutationRequest(
        endpoint="POST:/api/v1/ingest/fleet-lock",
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
        action=lambda: ingest_fleet_lock(session, ctx, payload),
    )
