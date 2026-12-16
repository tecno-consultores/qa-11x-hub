# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Read-only time-series trend analytics schemas (zero source code, SEC-06)."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Literal

from pydantic import Field

from qa_hub.schemas.common import StrictSchema

TrendWindowLiteral = Literal["30d", "90d", "180d"]


class VerificationCountsOut(StrictSchema):
    """Cryptographic verification distribution across ingested attestations."""

    verified_cosign: int = 0
    verified_hmac: int = 0
    verified_sha256_only: int = 0
    unsigned_cosign: int = 0


class TrendsSummaryOut(StrictSchema):
    """Consolidated time-window trend summary (MTTR, coverage/MSI, drift, Cosign)."""

    window: TrendWindowLiteral
    days: int
    repo_id: uuid.UUID | None = None
    generated_at_utc: datetime
    sarif_mttr_mean_hours: float | None = None
    sarif_mttr_median_hours: float | None = None
    sarif_resolved_count: int = 0
    sarif_open_count: int = 0
    latest_line_coverage_pct: float | None = None
    latest_branch_coverage_pct: float | None = None
    latest_mutation_msi_pct: float | None = None
    latest_mutation_mode: str | None = None
    latest_fleet_drift_count: int = 0
    verification_counts: VerificationCountsOut = Field(
        default_factory=VerificationCountsOut
    )


class SarifMttrPointOut(StrictSchema):
    """Single UTC daily bucket of SARIF finding resolution MTTR."""

    bucket_date: str
    resolved_count: int
    mean_hours: float | None = None
    median_hours: float | None = None


class SarifMttrTrendOut(StrictSchema):
    """SARIF MTTR time-series grouped by partialFingerprints first-seen -> resolved."""

    window: TrendWindowLiteral
    days: int
    repo_id: uuid.UUID | None = None
    mean_resolution_hours: float | None = None
    median_resolution_hours: float | None = None
    resolved_total: int = 0
    open_total: int = 0
    points: list[SarifMttrPointOut] = Field(default_factory=list)


class CoverageMsiPointOut(StrictSchema):
    """Single UTC daily bucket of line/branch coverage and mutation MSI."""

    bucket_date: str
    line_coverage_pct: float | None = None
    branch_coverage_pct: float | None = None
    mutation_msi_pct: float | None = None
    mutation_mode: str | None = None
    samples_count: int = 0


class CoverageMsiTrendOut(StrictSchema):
    """Coverage and mutation MSI time-series across attestations and CI gate runs."""

    window: TrendWindowLiteral
    days: int
    repo_id: uuid.UUID | None = None
    points: list[CoverageMsiPointOut] = Field(default_factory=list)


class FleetDriftPointOut(StrictSchema):
    """Single UTC daily bucket of fleet container drift and Cosign signatures."""

    bucket_date: str
    fleet_drift_count: int
    cosign_verified_count: int = 0
    snapshots_count: int = 0


class FleetDriftTrendOut(StrictSchema):
    """Fleet drift time-series from tenant-scoped fleet_snapshots."""

    window: TrendWindowLiteral
    days: int
    repo_id: uuid.UUID | None = None
    latest_drift_count: int = 0
    max_drift_count: int = 0
    points: list[FleetDriftPointOut] = Field(default_factory=list)
