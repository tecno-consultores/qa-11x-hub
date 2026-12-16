# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Repository lifecycle, security_invoker posture queries, and Vault HMAC key rotation."""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from qa_hub.db.models import (
    Attestation,
    CiGateRun,
    ComplianceManifest,
    Repository,
    SarifFinding,
    SarifReport,
)
from qa_hub.domain.cosign import (
    compute_public_key_sha256,
    validate_cosign_public_key_pem,
)
from qa_hub.schemas.repository import (
    AttestationItemOut,
    CiGateHistoryItemOut,
    ComplianceManifestHistoryItemOut,
    CosignKeyUpdateOut,
    HmacKeyRotateOut,
    RepositoryCreate,
    RepositoryDetailOut,
    RepositorySummaryOut,
    SarifHistoryItemOut,
    SuppressionAgingItemOut,
)
from qa_hub.security.rbac import (
    ADMIN_ROLES,
    READ_ROLES,
    AuthContext,
    assert_service_role,
)
from qa_hub.security.sanitize import sanitize_text, validate_repo_slug
from qa_hub.security.vault import VaultAadContext, VaultService
from qa_hub.services.audit_service import AuditWriteInput, write_worm_audit


class ResourceNotFoundError(LookupError):
    """Raised when a tenant-scoped repository does not exist."""


class DuplicateResourceError(ValueError):
    """Raised when attempting to register a duplicate repository slug."""


@dataclass(frozen=True, slots=True)
class RepoListFilters:
    """Optional query filters for repository listing."""

    tier: str | None = None
    verdict: str | None = None
    risk_level: str | None = None
    limit: int = 100
    offset: int = 0


@dataclass(frozen=True, slots=True)
class HmacRotateCommand:
    """Parameters for rotating a repository HMAC key."""

    repo_id: uuid.UUID
    raw_hmac_key: str
    vault: VaultService


@dataclass(frozen=True, slots=True)
class CosignKeyCommand:
    """Parameters for registering or rotating a repository Cosign public key PEM."""

    repo_id: uuid.UUID
    raw_public_key_pem: str


def _to_float_or_none(val: Any) -> float | None:
    return float(val) if val is not None else None


def map_posture_row(row: dict[str, Any], latest_qa11x: str) -> RepositorySummaryOut:
    """Convert a v_tenant_repository_posture SQL row into RepositorySummaryOut."""
    qa_ver = str(row["qa11x_version"])
    return RepositorySummaryOut(
        repository_id=uuid.UUID(str(row["repository_id"])),
        slug=str(row["slug"]),
        display_name=str(row["display_name"]),
        declared_tier=str(row["declared_tier"]),
        qa11x_version=qa_ver,
        version_drift=qa_ver != latest_qa11x,
        hmac_configured=bool(row["hmac_configured"]),
        fleet_lock_sha256=row["fleet_lock_sha256"],
        fleet_version=row["fleet_version"],
        fleet_drift_count=int(row["fleet_drift_count"]),
        latest_verdict=row["latest_verdict"],
        latest_risk_level=row["latest_risk_level"],
        latest_signature_status=row["latest_signature_status"],
        latest_line_coverage_pct=_to_float_or_none(row["latest_line_coverage_pct"]),
        latest_branch_coverage_pct=_to_float_or_none(row["latest_branch_coverage_pct"]),
        latest_attestation_at=row["latest_attestation_at"],
        latest_git_head_sha=row["latest_git_head_sha"],
        latest_sarif_critical=int(row["latest_sarif_critical"]),
        latest_sarif_high=int(row["latest_sarif_high"]),
        latest_sarif_medium=int(row["latest_sarif_medium"]),
        latest_sarif_low=int(row["latest_sarif_low"]),
        latest_suppression_count=int(row["latest_suppression_count"]),
        stacks=list(row.get("stacks") or []),
        latest_ci_gate_verdict=row.get("latest_ci_gate_verdict"),
        latest_ci_gate_provider=row.get("latest_ci_gate_provider"),
        latest_ci_gate_at=row.get("latest_ci_gate_at"),
        latest_compliance_verdict=row.get("latest_compliance_verdict"),
        latest_compliance_sha256=row.get("latest_compliance_sha256"),
        latest_compliance_at=row.get("latest_compliance_at"),
        cosign_configured=bool(row.get("cosign_configured", False)),
        latest_cosign_status=row.get("latest_cosign_status"),
        latest_mutation_msi_pct=_to_float_or_none(row.get("latest_mutation_msi_pct")),
        latest_mutation_mode=row.get("latest_mutation_mode"),
        latest_compliance_cosign_status=row.get("latest_compliance_cosign_status"),
    )


def _encrypt_optional_hmac(
    vault: VaultService,
    tenant_id: uuid.UUID,
    repo_id: uuid.UUID,
    raw_hmac_key: str | None,
) -> tuple[str | None, str | None, str | None]:
    if not raw_hmac_key:
        return None, None, None
    aad = VaultAadContext(tenant_id=str(tenant_id), purpose=f"repo-hmac:{repo_id}")
    blob = vault.encrypt(raw_hmac_key.encode("utf-8"), aad)
    return blob.ciphertext_b64, blob.nonce_b64, blob.kid


async def create_repository(
    session: AsyncSession,
    auth: AuthContext,
    payload: RepositoryCreate,
    vault: VaultService,
) -> RepositorySummaryOut:
    """Register a new repository with optional AES-256-GCM encrypted HMAC key."""
    assert_service_role(auth, ADMIN_ROLES)
    slug = validate_repo_slug(payload.slug)
    existing = (
        await session.execute(
            select(Repository.id).where(
                Repository.tenant_id == auth.tenant_id, Repository.slug == slug
            )
        )
    ).scalar_one_or_none()
    if existing is not None:
        raise DuplicateResourceError(f"Repository '{slug}' already exists")

    repo_id = uuid.uuid4()
    cosign_pem = (
        validate_cosign_public_key_pem(payload.cosign_public_key_pem)
        if payload.cosign_public_key_pem
        else None
    )
    cipher, nonce, kid = _encrypt_optional_hmac(
        vault, auth.tenant_id, repo_id, payload.hmac_key
    )
    now = datetime.now(UTC)
    repo = Repository(
        id=repo_id,
        tenant_id=auth.tenant_id,
        slug=slug,
        display_name=sanitize_text(payload.display_name, max_len=180),
        declared_tier=payload.declared_tier,
        qa11x_version=sanitize_text(payload.qa11x_version, max_len=32),
        hmac_key_ciphertext=cipher,
        hmac_key_nonce=nonce,
        hmac_key_kid=kid,
        cosign_public_key_pem=cosign_pem,
        fleet_drift_count=0,
        created_at=now,
        updated_at=now,
    )
    session.add(repo)
    await session.flush()
    await write_worm_audit(
        session,
        auth,
        AuditWriteInput(
            resource_name=slug,
            action="repository.create",
            outcome="ALLOWED",
            details={
                "declared_tier": repo.declared_tier,
                "qa11x_version": repo.qa11x_version,
                "hmac_configured": cipher is not None,
                "cosign_configured": cosign_pem is not None,
            },
        ),
    )
    return RepositorySummaryOut(
        repository_id=repo.id,
        slug=repo.slug,
        display_name=repo.display_name,
        declared_tier=repo.declared_tier,
        qa11x_version=repo.qa11x_version,
        version_drift=False,
        hmac_configured=cipher is not None,
        cosign_configured=cosign_pem is not None,
        fleet_lock_sha256=None,
        fleet_version=None,
        fleet_drift_count=0,
        latest_verdict=None,
        latest_risk_level=None,
        latest_signature_status=None,
        latest_line_coverage_pct=None,
        latest_branch_coverage_pct=None,
        latest_attestation_at=None,
        latest_git_head_sha=None,
        latest_sarif_critical=0,
        latest_sarif_high=0,
        latest_sarif_medium=0,
        latest_sarif_low=0,
        latest_suppression_count=0,
    )


async def update_repository_cosign_key(
    session: AsyncSession,
    auth: AuthContext,
    cmd: CosignKeyCommand,
) -> CosignKeyUpdateOut:
    """Register or rotate a repository's Cosign PEM public key (rejects private keys)."""
    assert_service_role(auth, ADMIN_ROLES)
    normalized_pem = validate_cosign_public_key_pem(cmd.raw_public_key_pem)
    repo = (
        await session.execute(
            select(Repository).where(
                Repository.id == cmd.repo_id, Repository.tenant_id == auth.tenant_id
            )
        )
    ).scalar_one_or_none()
    if repo is None:
        raise ResourceNotFoundError("Repository not found")

    key_sha256 = compute_public_key_sha256(normalized_pem)
    updated_at = datetime.now(UTC)
    repo.cosign_public_key_pem = normalized_pem
    repo.updated_at = updated_at
    await session.flush()
    await write_worm_audit(
        session,
        auth,
        AuditWriteInput(
            resource_name=repo.slug,
            action="repository.cosign_key.update",
            outcome="ALLOWED",
            details={"public_key_sha256": key_sha256},
        ),
    )
    return CosignKeyUpdateOut(
        repository_id=repo.id,
        slug=repo.slug,
        cosign_configured=True,
        public_key_sha256=key_sha256,
        updated_at_utc=updated_at,
    )


async def rotate_repository_hmac_key(
    session: AsyncSession,
    auth: AuthContext,
    cmd: HmacRotateCommand,
) -> HmacKeyRotateOut:
    """Set or rotate a repository's HMAC key encrypted in Vault AES-256-GCM."""
    assert_service_role(auth, ADMIN_ROLES)
    repo = (
        await session.execute(
            select(Repository).where(
                Repository.id == cmd.repo_id, Repository.tenant_id == auth.tenant_id
            )
        )
    ).scalar_one_or_none()
    if repo is None:
        raise ResourceNotFoundError("Repository not found")

    aad = VaultAadContext(tenant_id=str(auth.tenant_id), purpose=f"repo-hmac:{repo.id}")
    blob = cmd.vault.encrypt(cmd.raw_hmac_key.encode("utf-8"), aad)
    rotated_at = datetime.now(UTC)
    repo.hmac_key_ciphertext = blob.ciphertext_b64
    repo.hmac_key_nonce = blob.nonce_b64
    repo.hmac_key_kid = blob.kid
    repo.updated_at = rotated_at
    await session.flush()
    await write_worm_audit(
        session,
        auth,
        AuditWriteInput(
            resource_name=repo.slug,
            action="repository.hmac_key.rotate",
            outcome="ALLOWED",
            details={"key_id": blob.kid},
        ),
    )
    return HmacKeyRotateOut(
        repository_id=repo.id,
        slug=repo.slug,
        hmac_configured=True,
        key_id=blob.kid,
        rotated_at_utc=rotated_at,
    )


def _matches_filters(item: RepositorySummaryOut, filters: RepoListFilters) -> bool:
    checks = (
        filters.tier is None or item.declared_tier == filters.tier,
        filters.verdict is None or item.latest_verdict == filters.verdict,
        filters.risk_level is None or item.latest_risk_level == filters.risk_level,
    )
    return all(checks)


async def list_all_repositories(
    session: AsyncSession,
    auth: AuthContext,
    latest_qa11x: str,
) -> list[RepositorySummaryOut]:
    """Query all tenant repository posture rows without pagination truncation."""
    assert_service_role(auth, READ_ROLES)
    rows = (
        (
            await session.execute(
                text("SELECT * FROM v_tenant_repository_posture ORDER BY slug ASC")
            )
        )
        .mappings()
        .all()
    )
    return [map_posture_row(dict(row), latest_qa11x) for row in rows]


async def list_repositories(
    session: AsyncSession,
    auth: AuthContext,
    latest_qa11x: str,
    filters: RepoListFilters | None = None,
) -> list[RepositorySummaryOut]:
    """Query v_tenant_repository_posture (security_invoker) with optional filters."""
    mapped = await list_all_repositories(session, auth, latest_qa11x)
    active_filters = filters or RepoListFilters()
    safe_limit = max(1, min(active_filters.limit, 100))
    safe_offset = max(0, active_filters.offset)
    filtered = [item for item in mapped if _matches_filters(item, active_filters)]
    return filtered[safe_offset : safe_offset + safe_limit]


def _map_attestation(row: Attestation) -> AttestationItemOut:
    return AttestationItemOut(
        id=row.id,
        generated_at_utc=row.generated_at_utc,
        git_head_sha=row.git_head_sha,
        verdict=row.verdict,
        risk_level=row.risk_level,
        signature_status=row.signature_status,
        cosign_status=row.cosign_status,
        cosign_bundle_sha256=row.cosign_bundle_sha256,
        line_coverage_pct=_to_float_or_none(row.line_coverage_pct),
        branch_coverage_pct=_to_float_or_none(row.branch_coverage_pct),
        release_gate_decision=row.release_gate_decision,
        breaker_blocked=row.breaker_blocked,
        qa_evidence_stages=list(row.qa_evidence_stages),
        blocking_reasons=list(row.blocking_reasons),
    )


def _map_suppression_aging(row: SarifFinding, now: datetime) -> SuppressionAgingItemOut:
    origin = row.suppression_first_seen_at or row.first_seen_at
    aware = origin if origin.tzinfo else origin.replace(tzinfo=UTC)
    age_days = max(0, int((now - aware).total_seconds() // 86_400))
    return SuppressionAgingItemOut(
        fingerprint=row.fingerprint,
        rule_id=row.rule_id,
        artifact_uri=row.artifact_uri,
        first_seen_at=origin,
        last_seen_at=row.last_seen_at,
        age_days=age_days,
        justification=row.suppression_justification,
    )


async def _load_repo_governance_extras(
    session: AsyncSession,
    repo_id: uuid.UUID,
) -> tuple[
    list[SuppressionAgingItemOut],
    list[CiGateHistoryItemOut],
    list[ComplianceManifestHistoryItemOut],
]:
    now = datetime.now(UTC)
    sup_rows = (
        (
            await session.execute(
                select(SarifFinding)
                .where(
                    SarifFinding.repository_id == repo_id,
                    SarifFinding.is_suppressed.is_(True),
                    SarifFinding.status == "SUPPRESSED",
                )
                .order_by(SarifFinding.first_seen_at.asc())
                .limit(50)
            )
        )
        .scalars()
        .all()
    )
    ci_rows = (
        (
            await session.execute(
                select(CiGateRun)
                .where(CiGateRun.repository_id == repo_id)
                .order_by(CiGateRun.created_at.desc())
                .limit(20)
            )
        )
        .scalars()
        .all()
    )
    comp_rows = (
        (
            await session.execute(
                select(ComplianceManifest)
                .where(ComplianceManifest.repository_id == repo_id)
                .order_by(ComplianceManifest.created_at.desc())
                .limit(20)
            )
        )
        .scalars()
        .all()
    )
    return (
        [_map_suppression_aging(item, now) for item in sup_rows],
        [CiGateHistoryItemOut.model_validate(item) for item in ci_rows],
        [ComplianceManifestHistoryItemOut.model_validate(item) for item in comp_rows],
    )


async def get_repository_detail(
    session: AsyncSession,
    auth: AuthContext,
    repo_id: uuid.UUID,
    latest_qa11x: str,
) -> RepositoryDetailOut:
    """Return full posture, recent attestations, SARIF trends, CI gates, and compliance history."""
    assert_service_role(auth, READ_ROLES)
    row = (
        (
            await session.execute(
                text(
                    "SELECT * FROM v_tenant_repository_posture "
                    "WHERE repository_id = :repo_id"
                ),
                {"repo_id": str(repo_id)},
            )
        )
        .mappings()
        .first()
    )
    if row is None:
        raise ResourceNotFoundError("Repository not found")

    att_rows = (
        (
            await session.execute(
                select(Attestation)
                .where(Attestation.repository_id == repo_id)
                .order_by(Attestation.created_at.desc())
                .limit(20)
            )
        )
        .scalars()
        .all()
    )
    sarif_rows = (
        (
            await session.execute(
                select(SarifReport)
                .where(SarifReport.repository_id == repo_id)
                .order_by(SarifReport.created_at.desc())
                .limit(20)
            )
        )
        .scalars()
        .all()
    )
    sup_aging, ci_runs, comp_manifests = await _load_repo_governance_extras(
        session, repo_id
    )

    return RepositoryDetailOut(
        repository=map_posture_row(dict(row), latest_qa11x),
        attestations=[_map_attestation(item) for item in att_rows],
        sarif_reports=[SarifHistoryItemOut.model_validate(item) for item in sarif_rows],
        suppression_aging=sup_aging,
        ci_gate_runs=ci_runs,
        compliance_manifests=comp_manifests,
    )
