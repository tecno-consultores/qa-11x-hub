# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Read-only tenant-isolated trend analytics services (MTTR, coverage+MSI, fleet drift, Cosign)."""

from __future__ import annotations

import uuid
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from statistics import mean, median
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from qa_hub.db.models import (
    Attestation,
    CiGateRun,
    FleetSnapshot,
    Repository,
    SarifFinding,
)
from qa_hub.domain.cosign import CosignStatus
from qa_hub.schemas.trends import (
    CoverageMsiPointOut,
    CoverageMsiTrendOut,
    FleetDriftPointOut,
    FleetDriftTrendOut,
    SarifMttrPointOut,
    SarifMttrTrendOut,
    TrendsSummaryOut,
    TrendWindowLiteral,
    VerificationCountsOut,
)
from qa_hub.security.rbac import READ_ROLES, AuthContext, assert_service_role
from qa_hub.services.repo_service import ResourceNotFoundError

_WINDOW_DAYS: dict[TrendWindowLiteral, int] = {
    "30d": 30,
    "90d": 90,
    "180d": 180,
}


@dataclass(slots=True)
class _CoverageBucket:
    lines: list[float] = field(default_factory=list)
    branches: list[float] = field(default_factory=list)
    msi_values: list[float] = field(default_factory=list)
    last_mode: str | None = None
    samples: int = 0


def _ensure_utc(dt: datetime) -> datetime:
    return dt.astimezone(UTC) if dt.tzinfo else dt.replace(tzinfo=UTC)


def _date_key(dt: datetime) -> str:
    return _ensure_utc(dt).strftime("%Y-%m-%d")


def _avg_rounded(values: list[float]) -> float | None:
    return round(mean(values), 2) if values else None


def _median_rounded(values: list[float]) -> float | None:
    return round(median(values), 2) if values else None


def _window_cutoff(window: TrendWindowLiteral) -> tuple[int, datetime]:
    days = _WINDOW_DAYS[window]
    return days, datetime.now(UTC) - timedelta(days=days)


async def _ensure_repo_in_tenant(
    session: AsyncSession,
    tenant_id: uuid.UUID,
    repo_id: uuid.UUID | None,
) -> None:
    if repo_id is None:
        return
    found = (
        await session.execute(
            select(Repository.id).where(
                Repository.id == repo_id, Repository.tenant_id == tenant_id
            )
        )
    ).scalar_one_or_none()
    if found is None:
        raise ResourceNotFoundError("Repository not found")


async def _fetch_sarif_findings(
    session: AsyncSession,
    tenant_id: uuid.UUID,
    repo_id: uuid.UUID | None,
) -> list[SarifFinding]:
    stmt = select(SarifFinding).where(SarifFinding.tenant_id == tenant_id)
    if repo_id is not None:
        stmt = stmt.where(SarifFinding.repository_id == repo_id)
    return list((await session.execute(stmt)).scalars().all())


async def _fetch_attestations(
    session: AsyncSession,
    tenant_id: uuid.UUID,
    cutoff: datetime,
    repo_id: uuid.UUID | None,
) -> list[Attestation]:
    stmt = (
        select(Attestation)
        .where(Attestation.tenant_id == tenant_id, Attestation.created_at >= cutoff)
        .order_by(Attestation.created_at.asc())
    )
    if repo_id is not None:
        stmt = stmt.where(Attestation.repository_id == repo_id)
    return list((await session.execute(stmt)).scalars().all())


async def _fetch_ci_gate_runs(
    session: AsyncSession,
    tenant_id: uuid.UUID,
    cutoff: datetime,
    repo_id: uuid.UUID | None,
) -> list[CiGateRun]:
    stmt = (
        select(CiGateRun)
        .where(CiGateRun.tenant_id == tenant_id, CiGateRun.created_at >= cutoff)
        .order_by(CiGateRun.created_at.asc())
    )
    if repo_id is not None:
        stmt = stmt.where(CiGateRun.repository_id == repo_id)
    return list((await session.execute(stmt)).scalars().all())


async def _fetch_fleet_snapshots(
    session: AsyncSession,
    tenant_id: uuid.UUID,
    cutoff: datetime,
    repo_id: uuid.UUID | None,
) -> list[FleetSnapshot]:
    stmt = (
        select(FleetSnapshot)
        .where(FleetSnapshot.tenant_id == tenant_id, FleetSnapshot.created_at >= cutoff)
        .order_by(FleetSnapshot.created_at.asc())
    )
    if repo_id is not None:
        stmt = stmt.where(FleetSnapshot.repository_id == repo_id)
    return list((await session.execute(stmt)).scalars().all())


def _resolution_hours(row: SarifFinding) -> float:
    resolved_ts = row.resolved_at or row.last_seen_at
    delta = _ensure_utc(resolved_ts) - _ensure_utc(row.first_seen_at)
    return max(0.0, round(delta.total_seconds() / 3600.0, 2))


def _record_resolved_finding(
    row: SarifFinding, cutoff: datetime, by_day: dict[str, list[float]]
) -> float | None:
    if row.status != "RESOLVED":
        return None
    resolved_ts = _ensure_utc(row.resolved_at or row.last_seen_at)
    if resolved_ts < cutoff:
        return None
    hrs = _resolution_hours(row)
    by_day[_date_key(resolved_ts)].append(hrs)
    return hrs


def _bucket_sarif_mttr(
    rows: list[SarifFinding], cutoff: datetime
) -> tuple[list[float], int, dict[str, list[float]]]:
    all_hours: list[float] = []
    open_count = sum(1 for row in rows if row.status == "OPEN")
    by_day: dict[str, list[float]] = defaultdict(list)
    for row in rows:
        hrs = _record_resolved_finding(row, cutoff, by_day)
        if hrs is not None:
            all_hours.append(hrs)
    return all_hours, open_count, by_day


async def get_sarif_mttr_trend(
    session: AsyncSession,
    auth: AuthContext,
    window: TrendWindowLiteral,
    repo_id: uuid.UUID | None = None,
) -> SarifMttrTrendOut:
    """Compute SARIF MTTR daily series grouped by partialFingerprints transitions."""
    assert_service_role(auth, READ_ROLES)
    await _ensure_repo_in_tenant(session, auth.tenant_id, repo_id)
    days, cutoff = _window_cutoff(window)
    rows = await _fetch_sarif_findings(session, auth.tenant_id, repo_id)
    all_hours, open_count, by_day = _bucket_sarif_mttr(rows, cutoff)

    points = [
        SarifMttrPointOut(
            bucket_date=day,
            resolved_count=len(vals),
            mean_hours=_avg_rounded(vals),
            median_hours=_median_rounded(vals),
        )
        for day, vals in sorted(by_day.items())
    ]
    return SarifMttrTrendOut(
        window=window,
        days=days,
        repo_id=repo_id,
        mean_resolution_hours=_avg_rounded(all_hours),
        median_resolution_hours=_median_rounded(all_hours),
        resolved_total=len(all_hours),
        open_total=open_count,
        points=points,
    )


def _merge_attestation_buckets(
    buckets: dict[str, _CoverageBucket], attestations: list[Attestation]
) -> None:
    for att in attestations:
        bucket = buckets[_date_key(att.created_at)]
        if att.line_coverage_pct is not None:
            bucket.lines.append(float(att.line_coverage_pct))
        if att.branch_coverage_pct is not None:
            bucket.branches.append(float(att.branch_coverage_pct))
        bucket.samples += 1


def _record_mutation_run(buckets: dict[str, _CoverageBucket], run: CiGateRun) -> None:
    if run.mutation_msi_pct is None and run.mutation_mode is None:
        return
    bucket = buckets[_date_key(run.created_at)]
    if run.mutation_msi_pct is not None:
        bucket.msi_values.append(float(run.mutation_msi_pct))
    if run.mutation_mode is not None:
        bucket.last_mode = run.mutation_mode
    bucket.samples += 1


def _merge_mutation_buckets(
    buckets: dict[str, _CoverageBucket], ci_runs: list[CiGateRun]
) -> None:
    for run in ci_runs:
        _record_mutation_run(buckets, run)


async def get_coverage_msi_trend(
    session: AsyncSession,
    auth: AuthContext,
    window: TrendWindowLiteral,
    repo_id: uuid.UUID | None = None,
) -> CoverageMsiTrendOut:
    """Compute daily line/branch coverage and mutation MSI series."""
    assert_service_role(auth, READ_ROLES)
    await _ensure_repo_in_tenant(session, auth.tenant_id, repo_id)
    days, cutoff = _window_cutoff(window)
    attestations = await _fetch_attestations(session, auth.tenant_id, cutoff, repo_id)
    ci_runs = await _fetch_ci_gate_runs(session, auth.tenant_id, cutoff, repo_id)

    buckets: dict[str, _CoverageBucket] = defaultdict(_CoverageBucket)
    _merge_attestation_buckets(buckets, attestations)
    _merge_mutation_buckets(buckets, ci_runs)

    points = [
        CoverageMsiPointOut(
            bucket_date=day,
            line_coverage_pct=_avg_rounded(item.lines),
            branch_coverage_pct=_avg_rounded(item.branches),
            mutation_msi_pct=_avg_rounded(item.msi_values),
            mutation_mode=item.last_mode,
            samples_count=item.samples,
        )
        for day, item in sorted(buckets.items())
    ]
    return CoverageMsiTrendOut(window=window, days=days, repo_id=repo_id, points=points)


def _bucket_fleet_snapshots(
    snapshots: list[FleetSnapshot],
) -> list[FleetDriftPointOut]:
    grouped: dict[str, list[FleetSnapshot]] = defaultdict(list)
    for snap in snapshots:
        grouped[_date_key(snap.created_at)].append(snap)
    points: list[FleetDriftPointOut] = []
    for day, items in sorted(grouped.items()):
        latest_drift = items[-1].fleet_drift_count
        cosign_ok = sum(
            1
            for item in items
            if item.cosign_status == CosignStatus.VERIFIED_COSIGN.value
        )
        points.append(
            FleetDriftPointOut(
                bucket_date=day,
                fleet_drift_count=latest_drift,
                cosign_verified_count=cosign_ok,
                snapshots_count=len(items),
            )
        )
    return points


async def get_fleet_drift_trend(
    session: AsyncSession,
    auth: AuthContext,
    window: TrendWindowLiteral,
    repo_id: uuid.UUID | None = None,
) -> FleetDriftTrendOut:
    """Compute historical fleet_drift_count trend from tenant-isolated fleet_snapshots."""
    assert_service_role(auth, READ_ROLES)
    await _ensure_repo_in_tenant(session, auth.tenant_id, repo_id)
    days, cutoff = _window_cutoff(window)
    snapshots = await _fetch_fleet_snapshots(session, auth.tenant_id, cutoff, repo_id)
    points = _bucket_fleet_snapshots(snapshots)
    latest_drift = snapshots[-1].fleet_drift_count if snapshots else 0
    max_drift = max((s.fleet_drift_count for s in snapshots), default=0)
    return FleetDriftTrendOut(
        window=window,
        days=days,
        repo_id=repo_id,
        latest_drift_count=latest_drift,
        max_drift_count=max_drift,
        points=points,
    )


def _count_verifications(attestations: list[Attestation]) -> VerificationCountsOut:
    cosign_ok = 0
    hmac_ok = 0
    sha_only = 0
    unsigned_cosign = 0
    for att in attestations:
        if att.cosign_status == CosignStatus.VERIFIED_COSIGN.value:
            cosign_ok += 1
        else:
            unsigned_cosign += 1
        if att.signature_status == "VERIFIED_HMAC":
            hmac_ok += 1
        elif att.signature_status == "VERIFIED_SHA256_ONLY":
            sha_only += 1
    return VerificationCountsOut(
        verified_cosign=cosign_ok,
        verified_hmac=hmac_ok,
        verified_sha256_only=sha_only,
        unsigned_cosign=unsigned_cosign,
    )


def _latest_non_null(items: list[Any], attr: str) -> Any:
    for item in reversed(items):
        val = getattr(item, attr, None)
        if val is not None:
            return val
    return None


def _opt_float(val: Any) -> float | None:
    return float(val) if val is not None else None


def _opt_str(val: Any) -> str | None:
    return str(val) if val is not None else None


async def get_trends_summary(
    session: AsyncSession,
    auth: AuthContext,
    window: TrendWindowLiteral,
    repo_id: uuid.UUID | None = None,
) -> TrendsSummaryOut:
    """Assemble consolidated window-scoped trend summary without source code (SEC-06)."""
    assert_service_role(auth, READ_ROLES)
    await _ensure_repo_in_tenant(session, auth.tenant_id, repo_id)
    days, cutoff = _window_cutoff(window)

    findings = await _fetch_sarif_findings(session, auth.tenant_id, repo_id)
    all_hours, open_count, _ = _bucket_sarif_mttr(findings, cutoff)
    attestations = await _fetch_attestations(session, auth.tenant_id, cutoff, repo_id)
    ci_runs = await _fetch_ci_gate_runs(session, auth.tenant_id, cutoff, repo_id)
    snapshots = await _fetch_fleet_snapshots(session, auth.tenant_id, cutoff, repo_id)

    return TrendsSummaryOut(
        window=window,
        days=days,
        repo_id=repo_id,
        generated_at_utc=datetime.now(UTC),
        sarif_mttr_mean_hours=_avg_rounded(all_hours),
        sarif_mttr_median_hours=_median_rounded(all_hours),
        sarif_resolved_count=len(all_hours),
        sarif_open_count=open_count,
        latest_line_coverage_pct=_opt_float(
            _latest_non_null(attestations, "line_coverage_pct")
        ),
        latest_branch_coverage_pct=_opt_float(
            _latest_non_null(attestations, "branch_coverage_pct")
        ),
        latest_mutation_msi_pct=_opt_float(
            _latest_non_null(ci_runs, "mutation_msi_pct")
        ),
        latest_mutation_mode=_opt_str(_latest_non_null(ci_runs, "mutation_mode")),
        latest_fleet_drift_count=snapshots[-1].fleet_drift_count if snapshots else 0,
        verification_counts=_count_verifications(attestations),
    )
