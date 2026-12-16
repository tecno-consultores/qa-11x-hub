# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""SQLAlchemy 2.0 multi-tenant ORM models in 100% parity with Alembic migrations."""

from __future__ import annotations

import uuid
from datetime import datetime
from decimal import Decimal
from typing import Any

from sqlalchemy import (
    BigInteger,
    Boolean,
    DateTime,
    ForeignKey,
    Identity,
    Index,
    Integer,
    Numeric,
    String,
    Text,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from qa_hub.db.base import Base
from qa_hub.db.governance_models import (
    CiGateRun,
    ComplianceManifest,
    FleetSnapshot,
    SarifFinding,
)

__all__ = [
    "ApiToken",
    "Attestation",
    "AuditLogWorm",
    "Base",
    "CiGateRun",
    "ComplianceManifest",
    "FleetSnapshot",
    "IdempotencyRecord",
    "Repository",
    "SarifFinding",
    "SarifReport",
    "Tenant",
]


class Tenant(Base):
    """Client organization / tenant isolated by PostgreSQL 17 FORCE RLS."""

    __tablename__ = "tenants"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True)
    slug: Mapped[str] = mapped_column(String(120), unique=True, nullable=False)
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    is_active: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default=text("true")
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class ApiToken(Base):
    """SHA-256 hashed Bearer API token bound to a single tenant and RBAC role."""

    __tablename__ = "api_tokens"
    __table_args__ = (Index("ix_api_tokens_tenant_id", "tenant_id"),)

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True)
    tenant_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
    )
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    token_prefix: Mapped[str] = mapped_column(String(16), nullable=False)
    role: Mapped[str] = mapped_column(String(24), nullable=False)
    label: Mapped[str] = mapped_column(String(120), nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class Repository(Base):
    """Registered QA-11X repository metadata and Vault-encrypted HMAC key."""

    __tablename__ = "repositories"
    __table_args__ = (
        UniqueConstraint("tenant_id", "slug", name="uq_repositories_tenant_slug"),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True)
    tenant_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
    )
    slug: Mapped[str] = mapped_column(String(180), nullable=False)
    display_name: Mapped[str] = mapped_column(String(180), nullable=False)
    declared_tier: Mapped[str] = mapped_column(String(24), nullable=False)
    qa11x_version: Mapped[str] = mapped_column(String(32), nullable=False)
    stacks: Mapped[list[str] | None] = mapped_column(JSONB, nullable=True)
    hmac_key_ciphertext: Mapped[str | None] = mapped_column(Text, nullable=True)
    hmac_key_nonce: Mapped[str | None] = mapped_column(String(64), nullable=True)
    hmac_key_kid: Mapped[str | None] = mapped_column(String(32), nullable=True)
    cosign_public_key_pem: Mapped[str | None] = mapped_column(Text, nullable=True)
    fleet_lock_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    fleet_version: Mapped[str | None] = mapped_column(String(32), nullable=True)
    fleet_drift_count: Mapped[int] = mapped_column(
        Integer, nullable=False, server_default=text("0")
    )
    fleet_images_snapshot: Mapped[dict[str, Any] | None] = mapped_column(
        JSONB, nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class Attestation(Base):
    """Cryptographically verified QA-11X pr_verdict_attestation.json record."""

    __tablename__ = "attestations"
    __table_args__ = (
        UniqueConstraint(
            "tenant_id",
            "idempotency_key",
            name="uq_attestations_tenant_idempotency",
        ),
        Index(
            "ix_attestations_tenant_repo_created",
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
    signature_status: Mapped[str] = mapped_column(String(32), nullable=False)
    generated_at_utc: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    git_head_sha: Mapped[str] = mapped_column(String(64), nullable=False)
    git_tree_sha: Mapped[str] = mapped_column(String(64), nullable=False)
    worktree_clean: Mapped[bool] = mapped_column(Boolean, nullable=False)
    manifest_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    attestation_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    hmac_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    cosign_status: Mapped[str | None] = mapped_column(String(32), nullable=True)
    cosign_bundle_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    verdict: Mapped[str] = mapped_column(String(32), nullable=False)
    risk_level: Mapped[str] = mapped_column(String(16), nullable=False)
    release_gate_decision: Mapped[str] = mapped_column(String(32), nullable=False)
    release_gate_scope: Mapped[str] = mapped_column(String(64), nullable=False)
    diff_coverage_status: Mapped[str] = mapped_column(String(32), nullable=False)
    line_coverage_pct: Mapped[Decimal | None] = mapped_column(
        Numeric(6, 2), nullable=True
    )
    branch_coverage_pct: Mapped[Decimal | None] = mapped_column(
        Numeric(6, 2), nullable=True
    )
    breaker_blocked: Mapped[bool] = mapped_column(Boolean, nullable=False)
    breaker_max_streak: Mapped[int] = mapped_column(Integer, nullable=False)
    breaker_total_oscillations: Mapped[int] = mapped_column(Integer, nullable=False)
    changed_files_count: Mapped[int] = mapped_column(Integer, nullable=False)
    ast_dependents_count: Mapped[int] = mapped_column(Integer, nullable=False)
    qa_evidence_stages: Mapped[list[str]] = mapped_column(JSONB, nullable=False)
    blocking_reasons: Mapped[list[str]] = mapped_column(JSONB, nullable=False)
    idempotency_key: Mapped[str] = mapped_column(String(128), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class SarifReport(Base):
    """Aggregated SARIF v2.1.0 posture summary (zero source code stored)."""

    __tablename__ = "sarif_reports"
    __table_args__ = (
        UniqueConstraint(
            "tenant_id",
            "idempotency_key",
            name="uq_sarif_reports_tenant_idempotency",
        ),
        Index(
            "ix_sarif_reports_tenant_repo_created",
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
    tool_name: Mapped[str] = mapped_column(String(120), nullable=False)
    sarif_version: Mapped[str] = mapped_column(String(16), nullable=False)
    critical_count: Mapped[int] = mapped_column(
        Integer, nullable=False, server_default=text("0")
    )
    high_count: Mapped[int] = mapped_column(
        Integer, nullable=False, server_default=text("0")
    )
    medium_count: Mapped[int] = mapped_column(
        Integer, nullable=False, server_default=text("0")
    )
    low_count: Mapped[int] = mapped_column(
        Integer, nullable=False, server_default=text("0")
    )
    suppression_count: Mapped[int] = mapped_column(
        Integer, nullable=False, server_default=text("0")
    )
    rules_summary: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, nullable=False)
    idempotency_key: Mapped[str] = mapped_column(String(128), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class IdempotencyRecord(Base):
    """Persistent PG17 backing store for atomic Idempotency-Key replay & conflicts."""

    __tablename__ = "idempotency_records"
    __table_args__ = (
        UniqueConstraint(
            "tenant_id",
            "endpoint",
            "idempotency_key",
            name="uq_idempotency_tenant_ep_key",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True)
    tenant_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
    )
    endpoint: Mapped[str] = mapped_column(String(128), nullable=False)
    idempotency_key: Mapped[str] = mapped_column(String(128), nullable=False)
    request_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    status_code: Mapped[int] = mapped_column(Integer, nullable=False)
    response_body: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class AuditLogWorm(Base):
    """Append-only SHA-256 hash-chained WORM audit ledger."""

    __tablename__ = "audit_log_worm"
    __table_args__ = (
        UniqueConstraint(
            "tenant_id",
            "seq_num",
            name="uq_audit_log_worm_tenant_seq",
        ),
        Index("ix_audit_log_worm_tenant_seq", "tenant_id", "seq_num"),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True)
    seq_num: Mapped[int] = mapped_column(
        BigInteger, Identity(always=False), nullable=False
    )
    tenant_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
    )
    actor_name: Mapped[str] = mapped_column(String(120), nullable=False)
    actor_role: Mapped[str] = mapped_column(String(24), nullable=False)
    resource_name: Mapped[str] = mapped_column(String(180), nullable=False)
    action: Mapped[str] = mapped_column(String(64), nullable=False)
    outcome: Mapped[str] = mapped_column(String(32), nullable=False)
    details: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    prev_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    entry_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
