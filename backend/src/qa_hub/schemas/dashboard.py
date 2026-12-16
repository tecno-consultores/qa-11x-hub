# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Executive dashboard summary and WORM audit trail schemas."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from qa_hub.schemas.common import StrictSchema


class TierDistribution(StrictSchema):
    """Repository count breakdown across QA-11X tiers."""

    starter: int
    standard: int
    enterprise: int


class DashboardSummaryOut(StrictSchema):
    """Consolidated executive posture KPIs for the authenticated tenant."""

    tenant_slug: str
    tenant_name: str
    viewer_role: str
    latest_qa11x_version: str
    total_repositories: int
    merge_ready_count: int
    merge_ready_pct: float
    tier_distribution: TierDistribution
    sarif_critical_total: int
    sarif_high_total: int
    sarif_medium_total: int
    active_suppressions_total: int
    version_drift_count: int
    fleet_drift_count: int
    verified_hmac_count: int
    verified_cosign_count: int = 0


class AuditLogEntryOut(StrictSchema):
    """Single immutable WORM audit log entry."""

    id: uuid.UUID
    seq_num: int
    actor_name: str
    actor_role: str
    resource_name: str
    action: str
    outcome: str
    details: dict[str, Any]
    prev_hash: str
    entry_hash: str
    created_at: datetime


class ChainVerifyOut(StrictSchema):
    """Result of full SHA-256 WORM hash-chain verification for a tenant."""

    valid: bool
    checked_entries: int
    latest_seq_num: int
    latest_hash: str | None
    broken_seq_num: int | None
    reason: str | None


class AuditCheckpointOut(StrictSchema):
    """Verifiable WORM ledger checkpoint digest for offline auditor verification."""

    schema_version: str = "1.0.0"
    tenant_id: uuid.UUID
    valid: bool
    seq_num: int
    entry_count: int
    latest_hash: str
    checkpoint_sha256: str
    generated_at_utc: str
