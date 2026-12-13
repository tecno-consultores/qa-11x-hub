# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Ingestion request and response schemas for attestations, SARIF, and fleet locks."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from pydantic import Field

from qa_hub.schemas.common import StrictSchema


class AttestationIngestIn(StrictSchema):
    """Wrapper preserving exact raw attestation JSON for canonical SHA-256/HMAC check."""

    repo_slug: str = Field(min_length=3, max_length=180)
    attestation: dict[str, Any]


class AttestationIngestOut(StrictSchema):
    """Persisted attestation response returned to CLI/ingestor."""

    id: uuid.UUID
    repository_id: uuid.UUID
    repo_slug: str
    signature_status: str
    verdict: str
    risk_level: str
    line_coverage_pct: float
    branch_coverage_pct: float
    git_head_sha: str
    ingested_at_utc: datetime


class SarifIngestIn(StrictSchema):
    """SARIF v2.1.0 ingestion request."""

    repo_slug: str = Field(min_length=3, max_length=180)
    sarif: dict[str, Any]


class SarifIngestOut(StrictSchema):
    """Persisted SARIF summary response."""

    id: uuid.UUID
    repository_id: uuid.UUID
    repo_slug: str
    tool_name: str
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    suppression_count: int
    ingested_at_utc: datetime


class FleetLockIngestIn(StrictSchema):
    """Fleet lockfile ingestion request from qa-11x-fleet-sync."""

    repo_slug: str = Field(min_length=3, max_length=180)
    fleet_lock: dict[str, Any]
    baseline_digests: dict[str, str] | None = None


class FleetLockIngestOut(StrictSchema):
    """Recalculated fleet digest and drift status for the repository."""

    repository_id: uuid.UUID
    repo_slug: str
    fleet_lock_sha256: str
    fleet_version: str
    images_count: int
    drift_count: int
    drifted_images: list[str]
