# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Read-only time-series trend analytics endpoints (PG17 RLS tenant-isolated, SEC-06)."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Query
from sqlalchemy.ext.asyncio import AsyncSession

from qa_hub.api.deps import get_auth_context, get_db_session
from qa_hub.schemas.trends import (
    CoverageMsiTrendOut,
    FleetDriftTrendOut,
    SarifMttrTrendOut,
    TrendsSummaryOut,
    TrendWindowLiteral,
)
from qa_hub.security.rbac import AuthContext
from qa_hub.services.trends_service import (
    get_coverage_msi_trend,
    get_fleet_drift_trend,
    get_sarif_mttr_trend,
    get_trends_summary,
)

router = APIRouter(prefix="/api/v1/trends", tags=["trends"])


@router.get("/summary", response_model=TrendsSummaryOut)
async def get_trends_summary_route(
    window: TrendWindowLiteral = Query(default="30d"),
    repo_id: uuid.UUID | None = Query(default=None),
    session: AsyncSession = Depends(get_db_session),
    auth: AuthContext = Depends(get_auth_context),
) -> TrendsSummaryOut:
    """Return consolidated tenant/repository trend summary across 30d, 90d, or 180d."""
    return await get_trends_summary(session, auth, window, repo_id)


@router.get("/sarif-mttr", response_model=SarifMttrTrendOut)
async def get_sarif_mttr_route(
    window: TrendWindowLiteral = Query(default="30d"),
    repo_id: uuid.UUID | None = Query(default=None),
    session: AsyncSession = Depends(get_db_session),
    auth: AuthContext = Depends(get_auth_context),
) -> SarifMttrTrendOut:
    """Return daily SARIF MTTR resolution hours grouped by partialFingerprints."""
    return await get_sarif_mttr_trend(session, auth, window, repo_id)


@router.get("/coverage-msi", response_model=CoverageMsiTrendOut)
async def get_coverage_msi_route(
    window: TrendWindowLiteral = Query(default="30d"),
    repo_id: uuid.UUID | None = Query(default=None),
    session: AsyncSession = Depends(get_db_session),
    auth: AuthContext = Depends(get_auth_context),
) -> CoverageMsiTrendOut:
    """Return daily line/branch coverage and mutation MSI series."""
    return await get_coverage_msi_trend(session, auth, window, repo_id)


@router.get("/fleet-drift", response_model=FleetDriftTrendOut)
async def get_fleet_drift_route(
    window: TrendWindowLiteral = Query(default="30d"),
    repo_id: uuid.UUID | None = Query(default=None),
    session: AsyncSession = Depends(get_db_session),
    auth: AuthContext = Depends(get_auth_context),
) -> FleetDriftTrendOut:
    """Return historical fleet_drift_count and Cosign verification series."""
    return await get_fleet_drift_trend(session, auth, window, repo_id)
