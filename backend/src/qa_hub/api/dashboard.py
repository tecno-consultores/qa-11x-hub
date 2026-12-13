# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Executive dashboard summary and JSON/CSV compliance export endpoints."""

from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, Depends, Query
from fastapi.responses import JSONResponse, Response
from sqlalchemy.ext.asyncio import AsyncSession

from qa_hub.api.deps import get_app_settings, get_auth_context, get_db_session
from qa_hub.config import Settings
from qa_hub.schemas.dashboard import DashboardSummaryOut
from qa_hub.security.rbac import AuthContext
from qa_hub.services.dashboard_service import (
    build_compliance_csv,
    build_compliance_json,
    build_dashboard_summary,
)

router = APIRouter(prefix="/api/v1", tags=["dashboard"])


@router.get("/dashboard/summary", response_model=DashboardSummaryOut)
async def get_dashboard_summary(
    session: AsyncSession = Depends(get_db_session),
    auth: AuthContext = Depends(get_auth_context),
    settings: Settings = Depends(get_app_settings),
) -> DashboardSummaryOut:
    """Return consolidated tenant KPIs for the executive governance dashboard."""
    return await build_dashboard_summary(
        session, auth, settings.hub_latest_qa11x_version
    )


@router.get("/exports/compliance")
async def get_compliance_export(
    export_format: Literal["json", "csv"] = Query(default="json", alias="format"),
    session: AsyncSession = Depends(get_db_session),
    auth: AuthContext = Depends(get_auth_context),
    settings: Settings = Depends(get_app_settings),
) -> Response:
    """Export compliance audit bundle as JSON or formula-safe CSV."""
    if export_format == "csv":
        csv_body = await build_compliance_csv(
            session, auth, settings.hub_latest_qa11x_version
        )
        return Response(
            content=csv_body,
            media_type="text/csv; charset=utf-8",
            headers={
                "Content-Disposition": (
                    f'attachment; filename="qa-11x-compliance-{auth.tenant_slug}.csv"'
                )
            },
        )
    bundle = await build_compliance_json(
        session, auth, settings.hub_latest_qa11x_version
    )
    return JSONResponse(
        content=bundle,
        headers={
            "Content-Disposition": (
                f'attachment; filename="qa-11x-compliance-{auth.tenant_slug}.json"'
            )
        },
    )
