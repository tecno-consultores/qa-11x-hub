# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""v0.2.0-v0.3.0 multi-tenant ORM models for SARIF dedup/aging, compliance manifests, and CI gates."""

from __future__ import annotations

import uuid
from datetime import datetime
from decimal import Decimal
from typing import Any

from sqlalchemy import (
    Boolean,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    Numeric,
    String,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from qa_hub.db.base import Base


class SarifFinding(Base):
    """Deduplicated zero-source SARIF finding & suppression aging tracker per repository."""

    __tablename__ = "sarif_findings"
    __table_args__ = (
        UniqueConstraint(
            "tenant_id",
            "repository_id",
            "fingerprint",
            name="uq_sarif_findings_tenant_repo_fp",
        ),
        Index(
            "ix_sarif_findings_tenant_repo_status",
            "tenant_id",
            "repository_id",
            "status",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True)
    tenant_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
    )
    repository_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("repositories.id", ondelete="CASCADE"),
        nullable=False,
    )
    fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    rule_id: Mapped[str] = mapped_column(String(120), nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    artifact_uri: Mapped[str] = mapped_column(String(240), nullable=False)
    start_line: Mapped[int] = mapped_column(
        Integer, nullable=False, server_default=text("0")
    )
    is_suppressed: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default=text("false")
    )
    suppression_justification: Mapped[str | None] = mapped_column(
        String(200), nullable=True
    )
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    occurrences: Mapped[int] = mapped_column(
        Integer, nullable=False, server_default=text("1")
    )
    first_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    suppression_first_seen_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    resolved_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )


class ComplianceManifest(Base):
    """Metadata-only compliance bundle-manifest.json (schema_version 1, zero source code)."""

    __tablename__ = "compliance_manifests"
    __table_args__ = (
        UniqueConstraint(
            "tenant_id",
            "idempotency_key",
            name="uq_compliance_manifests_tenant_idempotency",
        ),
        Index(
            "ix_compliance_manifests_tenant_repo_created",
            "tenant_id",
            "repository_id",
            "created_at",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True)
    tenant_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
    )
    repository_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("repositories.id", ondelete="CASCADE"),
        nullable=False,
    )
    schema_version: Mapped[int] = mapped_column(Integer, nullable=False)
    bundle_version: Mapped[str] = mapped_column(String(32), nullable=False)
    generated_at_utc: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    commit_sha: Mapped[str] = mapped_column(String(64), nullable=False)
    verdict: Mapped[str] = mapped_column(String(32), nullable=False)
    signature_status: Mapped[str] = mapped_column(String(32), nullable=False)
    manifest_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    hmac_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    cosign_status: Mapped[str | None] = mapped_column(String(32), nullable=True)
    cosign_bundle_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    files_count: Mapped[int] = mapped_column(Integer, nullable=False)
    resolved_counts: Mapped[dict[str, int]] = mapped_column(JSONB, nullable=False)
    idempotency_key: Mapped[str] = mapped_column(String(128), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class CiGateRun(Base):
    """Recorded ci_gate_result.json (schema_version 1.0.0) from qa-11x-ci-adapters."""

    __tablename__ = "ci_gate_runs"
    __table_args__ = (
        UniqueConstraint(
            "tenant_id",
            "idempotency_key",
            name="uq_ci_gate_runs_tenant_idempotency",
        ),
        Index(
            "ix_ci_gate_runs_tenant_repo_created",
            "tenant_id",
            "repository_id",
            "created_at",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True)
    tenant_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
    )
    repository_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("repositories.id", ondelete="CASCADE"),
        nullable=False,
    )
    schema_version: Mapped[str] = mapped_column(String(16), nullable=False)
    provider: Mapped[str] = mapped_column(String(32), nullable=False)
    tier: Mapped[str] = mapped_column(String(24), nullable=False)
    lang: Mapped[str] = mapped_column(String(16), nullable=False)
    verdict: Mapped[str] = mapped_column(String(32), nullable=False)
    exit_code: Mapped[int] = mapped_column(Integer, nullable=False)
    skipped_gates: Mapped[int] = mapped_column(
        Integer, nullable=False, server_default=text("0")
    )
    blast_plan_tier: Mapped[str | None] = mapped_column(String(32), nullable=True)
    estimated_savings_pct: Mapped[int | None] = mapped_column(Integer, nullable=True)
    graph_status: Mapped[str | None] = mapped_column(String(32), nullable=True)
    sarif_path: Mapped[str | None] = mapped_column(String(240), nullable=True)
    verdict_sha: Mapped[str | None] = mapped_column(String(64), nullable=True)
    exports: Mapped[str | None] = mapped_column(String(240), nullable=True)
    summary_metadata: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    mutation_msi_pct: Mapped[Decimal | None] = mapped_column(
        Numeric(5, 2), nullable=True
    )
    mutation_mode: Mapped[str | None] = mapped_column(String(16), nullable=True)
    idempotency_key: Mapped[str] = mapped_column(String(128), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class FleetSnapshot(Base):
    """Historical append-only fleet.lock.json drift and Cosign snapshot per repository."""

    __tablename__ = "fleet_snapshots"
    __table_args__ = (
        Index(
            "ix_fleet_snapshots_tenant_repo_created",
            "tenant_id",
            "repository_id",
            "created_at",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True)
    tenant_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
    )
    repository_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("repositories.id", ondelete="CASCADE"),
        nullable=False,
    )
    fleet_lock_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    fleet_version: Mapped[str] = mapped_column(String(32), nullable=False)
    fleet_drift_count: Mapped[int] = mapped_column(
        Integer, nullable=False, server_default=text("0")
    )
    cosign_status: Mapped[str | None] = mapped_column(String(32), nullable=True)
    cosign_bundle_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
