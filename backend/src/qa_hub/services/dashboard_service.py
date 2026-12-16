# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Executive dashboard KPIs and compliance JSON/CSV exports with CSV formula neutralization."""

from __future__ import annotations

import csv
import io
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from qa_hub.schemas.dashboard import DashboardSummaryOut, TierDistribution
from qa_hub.schemas.repository import RepositorySummaryOut
from qa_hub.security.rbac import READ_ROLES, AuthContext, assert_service_role
from qa_hub.security.sanitize import neutralize_csv_cell
from qa_hub.services.audit_service import verify_audit_chain
from qa_hub.services.repo_service import list_all_repositories

_CSV_COLUMNS: tuple[str, ...] = (
    "slug",
    "display_name",
    "declared_tier",
    "qa11x_version",
    "version_drift",
    "hmac_configured",
    "latest_verdict",
    "latest_risk_level",
    "latest_signature_status",
    "latest_line_coverage_pct",
    "latest_branch_coverage_pct",
    "latest_sarif_critical",
    "latest_sarif_high",
    "latest_suppression_count",
    "fleet_drift_count",
    "latest_ci_gate_verdict",
    "latest_compliance_verdict",
)


@dataclass(slots=True)
class _KpiTotals:
    merge_ready: int = 0
    sarif_critical: int = 0
    sarif_high: int = 0
    sarif_medium: int = 0
    suppressions: int = 0
    version_drift: int = 0
    fleet_drift: int = 0
    verified_hmac: int = 0
    verified_cosign: int = 0


def _compute_tier_distribution(repos: list[RepositorySummaryOut]) -> TierDistribution:
    counts = {"starter": 0, "standard": 0, "enterprise": 0}
    for repo in repos:
        if repo.declared_tier in counts:
            counts[repo.declared_tier] += 1
    return TierDistribution(
        starter=counts["starter"],
        standard=counts["standard"],
        enterprise=counts["enterprise"],
    )


def _accumulate_repo_metrics(acc: _KpiTotals, repo: RepositorySummaryOut) -> None:
    acc.merge_ready += int(repo.latest_verdict == "APTO PARA MERGE")
    acc.sarif_critical += repo.latest_sarif_critical
    acc.sarif_high += repo.latest_sarif_high
    acc.sarif_medium += repo.latest_sarif_medium
    acc.suppressions += repo.latest_suppression_count
    acc.version_drift += int(repo.version_drift)
    acc.fleet_drift += int(repo.fleet_drift_count > 0)
    acc.verified_hmac += int(repo.latest_signature_status == "VERIFIED_HMAC")
    acc.verified_cosign += int(repo.latest_cosign_status == "VERIFIED_COSIGN")


def _aggregate_kpis(repos: list[RepositorySummaryOut]) -> _KpiTotals:
    totals = _KpiTotals()
    for repo in repos:
        _accumulate_repo_metrics(totals, repo)
    return totals


async def build_dashboard_summary(
    session: AsyncSession,
    auth: AuthContext,
    latest_qa11x: str,
) -> DashboardSummaryOut:
    """Compute consolidated tenant executive KPIs from security_invoker posture view."""
    assert_service_role(auth, READ_ROLES)
    repos = await list_all_repositories(session, auth, latest_qa11x)
    total = len(repos)
    kpis = _aggregate_kpis(repos)
    merge_pct = round((kpis.merge_ready / total) * 100.0, 2) if total > 0 else 0.0
    return DashboardSummaryOut(
        tenant_slug=auth.tenant_slug,
        tenant_name=auth.tenant_name,
        viewer_role=auth.role.value,
        latest_qa11x_version=latest_qa11x,
        total_repositories=total,
        merge_ready_count=kpis.merge_ready,
        merge_ready_pct=merge_pct,
        tier_distribution=_compute_tier_distribution(repos),
        sarif_critical_total=kpis.sarif_critical,
        sarif_high_total=kpis.sarif_high,
        sarif_medium_total=kpis.sarif_medium,
        active_suppressions_total=kpis.suppressions,
        version_drift_count=kpis.version_drift,
        fleet_drift_count=kpis.fleet_drift,
        verified_hmac_count=kpis.verified_hmac,
        verified_cosign_count=kpis.verified_cosign,
    )


async def build_compliance_json(
    session: AsyncSession,
    auth: AuthContext,
    latest_qa11x: str,
) -> dict[str, Any]:
    """Assemble downloadable JSON compliance snapshot for ISO 27001 / SOC 2 / STIG."""
    assert_service_role(auth, READ_ROLES)
    summary = await build_dashboard_summary(session, auth, latest_qa11x)
    repos = await list_all_repositories(session, auth, latest_qa11x)
    worm_status = await verify_audit_chain(session, auth)
    return {
        "exported_at_utc": datetime.now(UTC).isoformat(),
        "summary": summary.model_dump(mode="json"),
        "worm_chain": worm_status.model_dump(mode="json"),
        "repositories": [repo.model_dump(mode="json") for repo in repos],
    }


async def build_compliance_csv(
    session: AsyncSession,
    auth: AuthContext,
    latest_qa11x: str,
) -> str:
    """Render compliance CSV neutralizing formula-injection prefixes (=, +, -, @)."""
    assert_service_role(auth, READ_ROLES)
    repos = await list_all_repositories(session, auth, latest_qa11x)
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(_CSV_COLUMNS)
    for repo in repos:
        data = repo.model_dump(mode="json")
        writer.writerow(
            [neutralize_csv_cell(data.get(col, "")) for col in _CSV_COLUMNS]
        )
    return buf.getvalue()
