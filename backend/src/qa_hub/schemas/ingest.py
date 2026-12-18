# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Ingestion request and response schemas for attestations, SARIF, fleet locks, metadata, compliance & CI gates."""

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
    cosign_bundle: dict[str, Any] | None = None
    cosign_payload_b64: str | None = Field(default=None, max_length=131_072)


class AttestationIngestOut(StrictSchema):
    """Persisted attestation response returned to CLI/ingestor."""

    id: uuid.UUID
    repository_id: uuid.UUID
    repo_slug: str
    signature_status: str
    cosign_status: str = "UNSIGNED"
    cosign_bundle_sha256: str | None = None
    verdict: str
    risk_level: str
    line_coverage_pct: float | None
    branch_coverage_pct: float | None
    git_head_sha: str
    ingested_at_utc: datetime


class SarifIngestIn(StrictSchema):
    """SARIF v2.1.0 ingestion request."""

    repo_slug: str = Field(min_length=3, max_length=180)
    sarif: dict[str, Any]


class SarifIngestOut(StrictSchema):
    """Persisted SARIF summary response with cross-scan deduplication counts."""

    id: uuid.UUID
    repository_id: uuid.UUID
    repo_slug: str
    tool_name: str
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    suppression_count: int
    new_findings_count: int = 0
    deduplicated_count: int = 0
    active_suppression_max_age_days: int = 0
    ingested_at_utc: datetime


class FleetLockIngestIn(StrictSchema):
    """Fleet lockfile ingestion request from qa-11x-fleet-sync."""

    repo_slug: str = Field(min_length=3, max_length=180)
    fleet_lock: dict[str, Any]
    baseline_digests: dict[str, str] | None = None
    fleet_hmac: str | None = Field(default=None, max_length=512)
    cosign_bundle: dict[str, Any] | None = None
    cosign_payload_b64: str | None = Field(default=None, max_length=131_072)


class FleetLockIngestOut(StrictSchema):
    """Recalculated fleet digest and drift status for the repository."""

    repository_id: uuid.UUID
    repo_slug: str
    fleet_lock_sha256: str
    fleet_version: str
    images_count: int
    drift_count: int
    drifted_images: list[str]
    certified_at: str | None = None
    hmac_verified: bool = False
    cosign_status: str = "UNSIGNED"
    cosign_bundle_sha256: str | None = None


class MetadataIngestIn(StrictSchema):
    """Repository .qa-11x.json v3 posture ingestion request."""

    repo_slug: str = Field(min_length=3, max_length=180)
    metadata: dict[str, Any]
    qa11x_version: str | None = Field(default=None, min_length=1, max_length=32)


class MetadataIngestOut(StrictSchema):
    """Updated repository posture response after ingesting .qa-11x.json v3."""

    repository_id: uuid.UUID
    repo_slug: str
    declared_tier: str
    qa11x_version: str
    stacks: list[str]
    updated_at_utc: datetime


class ComplianceManifestIngestIn(StrictSchema):
    """Metadata-only bundle-manifest.json (schema_version 1) ingestion request."""

    repo_slug: str = Field(min_length=3, max_length=180)
    manifest: dict[str, Any]
    cosign_bundle: dict[str, Any] | None = None
    cosign_payload_b64: str | None = Field(default=None, max_length=131_072)


class ComplianceManifestIngestOut(StrictSchema):
    """Persisted metadata-only compliance bundle manifest response."""

    id: uuid.UUID
    repository_id: uuid.UUID
    repo_slug: str
    bundle_version: str
    verdict: str
    signature_status: str
    cosign_status: str = "UNSIGNED"
    cosign_bundle_sha256: str | None = None
    manifest_sha256: str
    files_count: int
    resolved_counts: dict[str, int]
    ingested_at_utc: datetime


class CiGateIngestIn(StrictSchema):
    """ci_gate_result.json (schema_version 1.0.0) ingestion request."""

    repo_slug: str = Field(min_length=3, max_length=180)
    ci_gate: dict[str, Any]


class CiGateIngestOut(StrictSchema):
    """Persisted CI gate run response."""

    id: uuid.UUID
    repository_id: uuid.UUID
    repo_slug: str
    provider: str
    tier: str
    verdict: str
    exit_code: int
    skipped_gates: int
    mutation_msi_pct: float | None = None
    mutation_mode: str | None = None
    ingested_at_utc: datetime
