# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Ingestion services for signed attestations, SARIF v2.1.0, and fleet.lock.json."""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from qa_hub.db.models import Attestation, FleetSnapshot, Repository, SarifReport
from qa_hub.domain.attestation import (
    AttestationVerificationResult,
    SignatureStatus,
    verify_attestation,
)
from qa_hub.domain.cosign import (
    CosignVerificationError,
    CosignVerificationResult,
    decode_cosign_bundle_header,
    verify_cosign_bundle_offline,
)
from qa_hub.domain.fleet_lock import (
    FleetLockValidationError,
    evaluate_fleet_lock,
    verify_fleet_lock_hmac,
)
from qa_hub.domain.sarif import parse_sarif_report
from qa_hub.schemas.ingest import (
    AttestationIngestIn,
    AttestationIngestOut,
    FleetLockIngestIn,
    FleetLockIngestOut,
    SarifIngestIn,
    SarifIngestOut,
)
from qa_hub.security.rbac import INGEST_ROLES, AuthContext, assert_service_role
from qa_hub.security.sanitize import validate_repo_slug
from qa_hub.security.vault import (
    EncryptedBlob,
    VaultAadContext,
    VaultService,
    zeroize_buffer,
)
from qa_hub.services.audit_service import AuditWriteInput, write_worm_audit
from qa_hub.services.governance_ingest_service import sync_sarif_findings
from qa_hub.services.repo_service import ResourceNotFoundError

_REJECTED_STATUSES = frozenset(
    {SignatureStatus.SIGNATURE_MISMATCH, SignatureStatus.INVALID_SCHEMA}
)


class AttestationRejectedError(ValueError):
    """Raised with HTTP 422 when attestation fails schema or HMAC/SHA-256 check."""

    def __init__(self, status: SignatureStatus, reason: str) -> None:
        super().__init__(reason)
        self.status = status
        self.reason = reason


@dataclass(frozen=True, slots=True)
class IngestContext:
    """Bundled runtime dependencies for ingestion service operations."""

    auth: AuthContext
    idempotency_key: str
    vault: VaultService
    max_sarif_bytes: int
    cosign_bundle_header: str | None = None
    fleet_hmac_header: str | None = None
    fleet_signing_key: str | None = None


@dataclass(frozen=True, slots=True)
class _CosignCheckInput:
    action: str
    artifact_doc: dict[str, Any]
    body_bundle: dict[str, Any] | None
    raw_payload_b64: str | None


async def _verify_cosign_sidecar(
    session: AsyncSession,
    ctx: IngestContext,
    repo: Repository,
    check: _CosignCheckInput,
) -> CosignVerificationResult:
    try:
        bundle_doc = (
            decode_cosign_bundle_header(ctx.cosign_bundle_header)
            if ctx.cosign_bundle_header
            else check.body_bundle
        )
        return verify_cosign_bundle_offline(
            check.artifact_doc,
            bundle_doc,
            repo.cosign_public_key_pem,
            raw_payload_b64=check.raw_payload_b64,
        )
    except CosignVerificationError as exc:
        await write_worm_audit(
            session,
            ctx.auth,
            AuditWriteInput(
                resource_name=repo.slug,
                action=check.action,
                outcome="REJECTED",
                details={
                    "cosign_status": exc.status.value,
                    "reason": exc.reason[:200],
                },
            ),
        )
        await session.commit()
        raise


async def _load_repo_by_slug(
    session: AsyncSession,
    tenant_id: uuid.UUID,
    raw_slug: str,
) -> Repository:
    slug = validate_repo_slug(raw_slug)
    repo = (
        await session.execute(
            select(Repository).where(
                Repository.tenant_id == tenant_id, Repository.slug == slug
            )
        )
    ).scalar_one_or_none()
    if repo is None:
        raise ResourceNotFoundError(f"Repository '{slug}' is not registered")
    return repo


def _verify_with_repo_key(
    repo: Repository,
    payload: AttestationIngestIn,
    vault: VaultService,
) -> AttestationVerificationResult:
    has_key = all((repo.hmac_key_ciphertext, repo.hmac_key_nonce, repo.hmac_key_kid))
    if not has_key:
        return verify_attestation(payload.attestation, repo_hmac_key=None)
    blob = EncryptedBlob(
        ciphertext_b64=str(repo.hmac_key_ciphertext),
        nonce_b64=str(repo.hmac_key_nonce),
        kid=str(repo.hmac_key_kid),
    )
    aad = VaultAadContext(tenant_id=str(repo.tenant_id), purpose=f"repo-hmac:{repo.id}")
    with zeroize_buffer(vault.decrypt(blob, aad)) as key_buf:
        return verify_attestation(payload.attestation, repo_hmac_key=key_buf)


def _build_attestation_entity(
    ctx: IngestContext,
    repo: Repository,
    verification: AttestationVerificationResult,
    cosign_res: CosignVerificationResult,
) -> Attestation:
    env = verification.parsed
    if env is None or verification.generated_at is None:
        raise AttestationRejectedError(
            SignatureStatus.INVALID_SCHEMA, "Parsed attestation fields missing"
        )
    return Attestation(
        id=uuid.uuid4(),
        tenant_id=ctx.auth.tenant_id,
        repository_id=repo.id,
        schema_version=env.schema_version,
        signature_status=verification.status.value,
        cosign_status=cosign_res.status.value,
        cosign_bundle_sha256=cosign_res.bundle_sha256,
        generated_at_utc=verification.generated_at,
        git_head_sha=env.git_head_sha,
        git_tree_sha=env.git_tree_sha,
        worktree_clean=env.worktree_clean,
        manifest_sha256=env.manifest_sha256,
        attestation_sha256=env.attestation_sha256,
        hmac_sha256=env.hmac_sha256,
        verdict=env.verdict,
        risk_level=env.risk_level,
        release_gate_decision=env.release_gate.decision,
        release_gate_scope=env.release_gate.scope,
        diff_coverage_status=env.diff_coverage.status,
        line_coverage_pct=verification.line_coverage_decimal,
        branch_coverage_pct=verification.branch_coverage_decimal,
        breaker_blocked=env.breaker_health.blocked,
        breaker_max_streak=env.breaker_health.max_streak,
        breaker_total_oscillations=env.breaker_health.total_oscillations,
        changed_files_count=len(env.changed_files),
        ast_dependents_count=len(env.ast_dependents),
        qa_evidence_stages=list(env.qa_evidence_stages),
        blocking_reasons=list(env.blocking_reasons),
        idempotency_key=ctx.idempotency_key,
        created_at=datetime.now(UTC),
    )


async def _reject_attestation(
    session: AsyncSession,
    auth: AuthContext,
    repo_slug: str,
    verification: AttestationVerificationResult,
) -> None:
    reason = verification.error_reason or "Attestation verification failed"
    await write_worm_audit(
        session,
        auth,
        AuditWriteInput(
            resource_name=repo_slug,
            action="attestation.ingest",
            outcome="REJECTED",
            details={
                "signature_status": verification.status.value,
                "reason": reason[:200],
            },
        ),
    )
    await session.commit()
    raise AttestationRejectedError(verification.status, reason)


async def ingest_attestation(
    session: AsyncSession,
    ctx: IngestContext,
    payload: AttestationIngestIn,
) -> AttestationIngestOut:
    """Verify cryptographic signature and persist pr_verdict_attestation.json."""
    assert_service_role(ctx.auth, INGEST_ROLES)
    repo = await _load_repo_by_slug(session, ctx.auth.tenant_id, payload.repo_slug)
    verification = _verify_with_repo_key(repo, payload, ctx.vault)
    if verification.status in _REJECTED_STATUSES:
        await _reject_attestation(session, ctx.auth, repo.slug, verification)

    cosign_res = await _verify_cosign_sidecar(
        session,
        ctx,
        repo,
        _CosignCheckInput(
            action="attestation.ingest",
            artifact_doc=payload.attestation,
            body_bundle=payload.cosign_bundle,
            raw_payload_b64=payload.cosign_payload_b64,
        ),
    )
    record = _build_attestation_entity(ctx, repo, verification, cosign_res)
    now = record.created_at
    session.add(record)
    await session.flush()
    await write_worm_audit(
        session,
        ctx.auth,
        AuditWriteInput(
            resource_name=repo.slug,
            action="attestation.ingest",
            outcome="ACCEPTED",
            details={
                "signature_status": record.signature_status,
                "cosign_status": cosign_res.status.value,
                "verdict": record.verdict,
                "git_head_sha": record.git_head_sha,
            },
        ),
    )
    return AttestationIngestOut(
        id=record.id,
        repository_id=repo.id,
        repo_slug=repo.slug,
        signature_status=record.signature_status,
        cosign_status=cosign_res.status.value,
        cosign_bundle_sha256=cosign_res.bundle_sha256,
        verdict=record.verdict,
        risk_level=record.risk_level,
        line_coverage_pct=(
            float(record.line_coverage_pct)
            if record.line_coverage_pct is not None
            else None
        ),
        branch_coverage_pct=(
            float(record.branch_coverage_pct)
            if record.branch_coverage_pct is not None
            else None
        ),
        git_head_sha=record.git_head_sha,
        ingested_at_utc=now,
    )


async def ingest_sarif(
    session: AsyncSession,
    ctx: IngestContext,
    payload: SarifIngestIn,
) -> SarifIngestOut:
    """Validate SARIF v2.1.0 without storing source code and persist summary."""
    assert_service_role(ctx.auth, INGEST_ROLES)
    repo = await _load_repo_by_slug(session, ctx.auth.tenant_id, payload.repo_slug)
    summary = parse_sarif_report(payload.sarif, max_bytes=ctx.max_sarif_bytes)
    now = datetime.now(UTC)
    report = SarifReport(
        id=uuid.uuid4(),
        tenant_id=ctx.auth.tenant_id,
        repository_id=repo.id,
        tool_name=summary.tool_name,
        sarif_version=summary.sarif_version,
        critical_count=summary.critical_count,
        high_count=summary.high_count,
        medium_count=summary.medium_count,
        low_count=summary.low_count,
        suppression_count=summary.suppression_count,
        rules_summary=summary.rules_summary,
        idempotency_key=ctx.idempotency_key,
        created_at=now,
    )
    session.add(report)
    sync_stats = await sync_sarif_findings(session, ctx.auth, repo.id, summary.findings)
    await session.flush()
    await write_worm_audit(
        session,
        ctx.auth,
        AuditWriteInput(
            resource_name=repo.slug,
            action="sarif.ingest",
            outcome="ACCEPTED",
            details={
                "tool_name": summary.tool_name,
                "critical": summary.critical_count,
                "high": summary.high_count,
                "suppressions": summary.suppression_count,
                "new_findings": sync_stats.new_findings,
                "deduplicated": sync_stats.deduplicated,
            },
        ),
    )
    return SarifIngestOut(
        id=report.id,
        repository_id=repo.id,
        repo_slug=repo.slug,
        tool_name=report.tool_name,
        critical_count=report.critical_count,
        high_count=report.high_count,
        medium_count=report.medium_count,
        low_count=report.low_count,
        suppression_count=report.suppression_count,
        new_findings_count=sync_stats.new_findings,
        deduplicated_count=sync_stats.deduplicated,
        active_suppression_max_age_days=sync_stats.max_suppression_age_days,
        ingested_at_utc=now,
    )


def _verify_fleet_hmac_with_key(
    repo: Repository,
    ctx: IngestContext,
    payload: FleetLockIngestIn,
) -> bool:
    provided = (
        ctx.fleet_hmac_header
        if ctx.fleet_hmac_header is not None
        else payload.fleet_hmac
    )
    if ctx.fleet_signing_key:
        return verify_fleet_lock_hmac(
            payload.fleet_lock,
            provided,
            ctx.fleet_signing_key.encode("utf-8"),
            raw_payload_b64=payload.cosign_payload_b64,
        )
    has_repo_key = all(
        (repo.hmac_key_ciphertext, repo.hmac_key_nonce, repo.hmac_key_kid)
    )
    if not has_repo_key:
        return verify_fleet_lock_hmac(
            payload.fleet_lock,
            provided,
            None,
            raw_payload_b64=payload.cosign_payload_b64,
        )
    blob = EncryptedBlob(
        ciphertext_b64=str(repo.hmac_key_ciphertext),
        nonce_b64=str(repo.hmac_key_nonce),
        kid=str(repo.hmac_key_kid),
    )
    aad = VaultAadContext(tenant_id=str(repo.tenant_id), purpose=f"repo-hmac:{repo.id}")
    with zeroize_buffer(ctx.vault.decrypt(blob, aad)) as key_buf:
        return verify_fleet_lock_hmac(
            payload.fleet_lock,
            provided,
            key_buf,
            raw_payload_b64=payload.cosign_payload_b64,
        )


async def _verify_fleet_hmac_sidecar(
    session: AsyncSession,
    ctx: IngestContext,
    repo: Repository,
    payload: FleetLockIngestIn,
) -> bool:
    try:
        return _verify_fleet_hmac_with_key(repo, ctx, payload)
    except FleetLockValidationError as exc:
        await write_worm_audit(
            session,
            ctx.auth,
            AuditWriteInput(
                resource_name=repo.slug,
                action="fleet_lock.ingest",
                outcome="REJECTED",
                details={"reason": str(exc)[:200]},
            ),
        )
        await session.commit()
        raise


async def ingest_fleet_lock(
    session: AsyncSession,
    ctx: IngestContext,
    payload: FleetLockIngestIn,
) -> FleetLockIngestOut:
    """Ingest canonical v1.0 fleet.lock.json, verify HMAC/Cosign, and record drift."""
    assert_service_role(ctx.auth, INGEST_ROLES)
    repo = await _load_repo_by_slug(session, ctx.auth.tenant_id, payload.repo_slug)
    drift = evaluate_fleet_lock(payload.fleet_lock, payload.baseline_digests)
    hmac_verified = await _verify_fleet_hmac_sidecar(session, ctx, repo, payload)
    cosign_res = await _verify_cosign_sidecar(
        session,
        ctx,
        repo,
        _CosignCheckInput(
            action="fleet_lock.ingest",
            artifact_doc=payload.fleet_lock,
            body_bundle=payload.cosign_bundle,
            raw_payload_b64=payload.cosign_payload_b64,
        ),
    )
    now = datetime.now(UTC)
    repo.fleet_lock_sha256 = drift.fleet_lock_sha256
    repo.fleet_version = drift.fleet_version
    repo.fleet_drift_count = drift.drift_count
    repo.fleet_images_snapshot = drift.image_digests
    repo.updated_at = now
    session.add(
        FleetSnapshot(
            id=uuid.uuid4(),
            tenant_id=ctx.auth.tenant_id,
            repository_id=repo.id,
            fleet_lock_sha256=drift.fleet_lock_sha256,
            fleet_version=drift.fleet_version,
            fleet_drift_count=drift.drift_count,
            cosign_status=cosign_res.status.value,
            cosign_bundle_sha256=cosign_res.bundle_sha256,
            created_at=now,
        )
    )
    await session.flush()
    await write_worm_audit(
        session,
        ctx.auth,
        AuditWriteInput(
            resource_name=repo.slug,
            action="fleet_lock.ingest",
            outcome="ACCEPTED",
            details={
                "fleet_version": drift.fleet_version,
                "fleet_lock_sha256": drift.fleet_lock_sha256,
                "drift_count": drift.drift_count,
                "hmac_verified": hmac_verified,
                "cosign_status": cosign_res.status.value,
            },
        ),
    )
    return FleetLockIngestOut(
        repository_id=repo.id,
        repo_slug=repo.slug,
        fleet_lock_sha256=drift.fleet_lock_sha256,
        fleet_version=drift.fleet_version,
        images_count=drift.images_count,
        drift_count=drift.drift_count,
        drifted_images=drift.drifted_images,
        certified_at=drift.certified_at,
        hmac_verified=hmac_verified,
        cosign_status=cosign_res.status.value,
        cosign_bundle_sha256=cosign_res.bundle_sha256,
    )
