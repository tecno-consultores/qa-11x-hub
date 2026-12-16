# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Repository management, HMAC key rotation, and detailed posture schemas."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import Field

from qa_hub.schemas.common import StrictSchema

TierLiteral = Literal["starter", "standard", "enterprise"]


class RepositoryCreate(StrictSchema):
    """Payload to register a repository under the authenticated tenant."""

    slug: str = Field(min_length=3, max_length=180)
    display_name: str = Field(min_length=1, max_length=180)
    declared_tier: TierLiteral = "standard"
    qa11x_version: str = Field(default="3.20.1", min_length=1, max_length=32)
    hmac_key: str | None = Field(default=None, min_length=16, max_length=256)
    cosign_public_key_pem: str | None = Field(default=None, max_length=4096)


class CosignKeyUpdateIn(StrictSchema):
    """Payload to register or rotate a repository's Cosign PEM public key (SEC-06)."""

    cosign_public_key_pem: str = Field(min_length=32, max_length=4096)


class CosignKeyUpdateOut(StrictSchema):
    """Confirmation after Cosign public key registration (public fingerprint only)."""

    repository_id: uuid.UUID
    slug: str
    cosign_configured: bool
    public_key_sha256: str
    updated_at_utc: datetime


class HmacKeyRotateIn(StrictSchema):
    """Payload to set or rotate a repository's Vault-encrypted HMAC key."""

    hmac_key: str = Field(min_length=16, max_length=256)


class HmacKeyRotateOut(StrictSchema):
    """Confirmation after Vault encryption & persistence (never returns key)."""

    repository_id: uuid.UUID
    slug: str
    hmac_configured: bool
    key_id: str
    rotated_at_utc: datetime


class RepositorySummaryOut(StrictSchema):
    """Consolidated repository row backed by v_tenant_repository_posture."""

    repository_id: uuid.UUID
    slug: str
    display_name: str
    declared_tier: str
    qa11x_version: str
    version_drift: bool
    hmac_configured: bool
    fleet_lock_sha256: str | None
    fleet_version: str | None
    fleet_drift_count: int
    latest_verdict: str | None
    latest_risk_level: str | None
    latest_signature_status: str | None
    latest_line_coverage_pct: float | None
    latest_branch_coverage_pct: float | None
    latest_attestation_at: datetime | None
    latest_git_head_sha: str | None
    latest_sarif_critical: int
    latest_sarif_high: int
    latest_sarif_medium: int
    latest_sarif_low: int
    latest_suppression_count: int
    stacks: list[str] = Field(default_factory=list)
    latest_ci_gate_verdict: str | None = None
    latest_ci_gate_provider: str | None = None
    latest_ci_gate_at: datetime | None = None
    latest_compliance_verdict: str | None = None
    latest_compliance_sha256: str | None = None
    latest_compliance_at: datetime | None = None
    cosign_configured: bool = False
    latest_cosign_status: str | None = None
    latest_mutation_msi_pct: float | None = None
    latest_mutation_mode: str | None = None
    latest_compliance_cosign_status: str | None = None


class AttestationItemOut(StrictSchema):
    """Single historical attestation for repository detail view."""

    id: uuid.UUID
    generated_at_utc: datetime
    git_head_sha: str
    verdict: str
    risk_level: str
    signature_status: str
    cosign_status: str | None = None
    cosign_bundle_sha256: str | None = None
    line_coverage_pct: float | None
    branch_coverage_pct: float | None
    release_gate_decision: str
    breaker_blocked: bool
    qa_evidence_stages: list[str]
    blocking_reasons: list[str]


class SarifHistoryItemOut(StrictSchema):
    """Single historical SARIF summary for repository detail view."""

    id: uuid.UUID
    created_at: datetime
    tool_name: str
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    suppression_count: int
    rules_summary: list[dict[str, Any]]


class SuppressionAgingItemOut(StrictSchema):
    """Zero-source active qa-11x-ignore suppression age record."""

    fingerprint: str
    rule_id: str
    artifact_uri: str
    first_seen_at: datetime
    last_seen_at: datetime
    age_days: int
    justification: str | None


class CiGateHistoryItemOut(StrictSchema):
    """Recorded CI gate summary for repository detail view."""

    id: uuid.UUID
    created_at: datetime
    provider: str
    tier: str
    verdict: str
    exit_code: int
    skipped_gates: int
    mutation_msi_pct: float | None = None
    mutation_mode: str | None = None


class ComplianceManifestHistoryItemOut(StrictSchema):
    """Recorded metadata-only compliance bundle manifest summary."""

    id: uuid.UUID
    created_at: datetime
    bundle_version: str
    verdict: str
    signature_status: str
    cosign_status: str | None = None
    cosign_bundle_sha256: str | None = None
    manifest_sha256: str
    files_count: int


class RepositoryDetailOut(StrictSchema):
    """Detailed repository posture, attestations, SARIF trends, CI gates, and compliance manifests."""

    repository: RepositorySummaryOut
    attestations: list[AttestationItemOut]
    sarif_reports: list[SarifHistoryItemOut]
    suppression_aging: list[SuppressionAgingItemOut] = Field(default_factory=list)
    ci_gate_runs: list[CiGateHistoryItemOut] = Field(default_factory=list)
    compliance_manifests: list[ComplianceManifestHistoryItemOut] = Field(
        default_factory=list
    )
