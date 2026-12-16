# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Ingestion services for SARIF dedup/aging, .qa-11x.json metadata, compliance manifests, and CI gates."""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from decimal import Decimal

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from qa_hub.db.models import CiGateRun, ComplianceManifest, Repository, SarifFinding
from qa_hub.domain.cosign import (
    CosignVerificationError,
    CosignVerificationResult,
    decode_cosign_bundle_header,
    verify_cosign_bundle_offline,
)
from qa_hub.domain.governance import (
    CiGateResultSchema,
    GovernancePayloadError,
    VerifiedComplianceManifest,
    parse_ci_gate_result,
    parse_repo_metadata,
    verify_compliance_manifest,
)
from qa_hub.domain.sarif import SarifFindingMeta
from qa_hub.schemas.ingest import (
    CiGateIngestIn,
    CiGateIngestOut,
    ComplianceManifestIngestIn,
    ComplianceManifestIngestOut,
    MetadataIngestIn,
    MetadataIngestOut,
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
from qa_hub.services.repo_service import ResourceNotFoundError


@dataclass(frozen=True, slots=True)
class GovernanceIngestContext:
    """Bundled runtime dependencies for governance artifact ingestion."""

    auth: AuthContext
    idempotency_key: str
    vault: VaultService
    cosign_bundle_header: str | None = None


@dataclass(frozen=True, slots=True)
class SarifSyncStats:
    """Cross-scan SARIF deduplication and suppression-aging totals."""

    new_findings: int
    deduplicated: int
    max_suppression_age_days: int


async def _load_repo(
    session: AsyncSession, tenant_id: uuid.UUID, raw_slug: str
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


def _age_in_days(start: datetime | None, now: datetime) -> int:
    if start is None:
        return 0
    aware = start if start.tzinfo else start.replace(tzinfo=UTC)
    return max(0, int((now - aware).total_seconds() // 86_400))


def _sync_suppression_timestamp(
    existing: SarifFinding, is_suppressed: bool, now: datetime
) -> None:
    if not is_suppressed:
        existing.suppression_first_seen_at = None
        return
    if existing.suppression_first_seen_at is None:
        existing.suppression_first_seen_at = now


def _update_existing_finding(
    existing: SarifFinding, meta: SarifFindingMeta, now: datetime
) -> None:
    existing.severity = meta.severity
    existing.artifact_uri = meta.artifact_uri
    existing.start_line = meta.start_line
    existing.is_suppressed = meta.is_suppressed
    existing.suppression_justification = meta.suppression_justification
    existing.status = "SUPPRESSED" if meta.is_suppressed else "OPEN"
    existing.occurrences += 1
    existing.last_seen_at = now
    existing.resolved_at = None
    _sync_suppression_timestamp(existing, meta.is_suppressed, now)


def _build_new_finding(
    tenant_id: uuid.UUID,
    repo_id: uuid.UUID,
    meta: SarifFindingMeta,
    now: datetime,
) -> SarifFinding:
    return SarifFinding(
        id=uuid.uuid4(),
        tenant_id=tenant_id,
        repository_id=repo_id,
        fingerprint=meta.fingerprint,
        rule_id=meta.rule_id,
        severity=meta.severity,
        artifact_uri=meta.artifact_uri,
        start_line=meta.start_line,
        is_suppressed=meta.is_suppressed,
        suppression_justification=meta.suppression_justification,
        status="SUPPRESSED" if meta.is_suppressed else "OPEN",
        occurrences=1,
        first_seen_at=now,
        last_seen_at=now,
        suppression_first_seen_at=now if meta.is_suppressed else None,
    )


def _resolve_absent_findings(
    by_fp: dict[str, SarifFinding], seen_fps: set[str], now: datetime
) -> None:
    for fp, row in by_fp.items():
        if fp not in seen_fps and row.status != "RESOLVED":
            row.status = "RESOLVED"
            row.resolved_at = now


async def sync_sarif_findings(
    session: AsyncSession,
    auth: AuthContext,
    repo_id: uuid.UUID,
    findings: tuple[SarifFindingMeta, ...],
) -> SarifSyncStats:
    """Deduplicate SARIF findings across scans and compute suppression age without source code."""
    now = datetime.now(UTC)
    existing_rows = (
        (
            await session.execute(
                select(SarifFinding).where(
                    SarifFinding.tenant_id == auth.tenant_id,
                    SarifFinding.repository_id == repo_id,
                )
            )
        )
        .scalars()
        .all()
    )
    by_fp = {row.fingerprint: row for row in existing_rows}
    seen_fps: set[str] = set()
    new_count = 0
    dedup_count = 0
    max_age = 0

    for meta in findings:
        seen_fps.add(meta.fingerprint)
        existing = by_fp.get(meta.fingerprint)
        if existing is not None:
            _update_existing_finding(existing, meta, now)
            dedup_count += 1
            max_age = max(
                max_age, _age_in_days(existing.suppression_first_seen_at, now)
            )
        else:
            session.add(_build_new_finding(auth.tenant_id, repo_id, meta, now))
            new_count += 1

    _resolve_absent_findings(by_fp, seen_fps, now)
    return SarifSyncStats(
        new_findings=new_count,
        deduplicated=dedup_count,
        max_suppression_age_days=max_age,
    )


async def ingest_metadata(
    session: AsyncSession,
    ctx: GovernanceIngestContext,
    payload: MetadataIngestIn,
) -> MetadataIngestOut:
    """Update repository .qa-11x.json v3 posture (tier, qa11x_version, stacks)."""
    assert_service_role(ctx.auth, INGEST_ROLES)
    repo = await _load_repo(session, ctx.auth.tenant_id, payload.repo_slug)
    parsed = parse_repo_metadata(payload.metadata, payload.qa11x_version)
    now = datetime.now(UTC)
    repo.declared_tier = parsed.declared_tier
    repo.stacks = parsed.stacks
    if parsed.qa11x_version is not None:
        repo.qa11x_version = parsed.qa11x_version
    repo.updated_at = now
    await session.flush()
    await write_worm_audit(
        session,
        ctx.auth,
        AuditWriteInput(
            resource_name=repo.slug,
            action="metadata.ingest",
            outcome="ACCEPTED",
            details={
                "declared_tier": repo.declared_tier,
                "qa11x_version": repo.qa11x_version,
                "stacks": parsed.stacks,
            },
        ),
    )
    return MetadataIngestOut(
        repository_id=repo.id,
        repo_slug=repo.slug,
        declared_tier=repo.declared_tier,
        qa11x_version=repo.qa11x_version,
        stacks=list(repo.stacks or []),
        updated_at_utc=now,
    )


def _verify_manifest_with_repo_key(
    repo: Repository,
    payload: ComplianceManifestIngestIn,
    vault: VaultService,
) -> VerifiedComplianceManifest:
    has_key = all((repo.hmac_key_ciphertext, repo.hmac_key_nonce, repo.hmac_key_kid))
    if not has_key:
        return verify_compliance_manifest(payload.manifest, repo_hmac_key=None)
    blob = EncryptedBlob(
        ciphertext_b64=str(repo.hmac_key_ciphertext),
        nonce_b64=str(repo.hmac_key_nonce),
        kid=str(repo.hmac_key_kid),
    )
    aad = VaultAadContext(tenant_id=str(repo.tenant_id), purpose=f"repo-hmac:{repo.id}")
    with zeroize_buffer(vault.decrypt(blob, aad)) as key_buf:
        return verify_compliance_manifest(payload.manifest, repo_hmac_key=key_buf)


async def _verify_manifest_cosign(
    session: AsyncSession,
    ctx: GovernanceIngestContext,
    repo: Repository,
    payload: ComplianceManifestIngestIn,
) -> CosignVerificationResult:
    try:
        bundle_doc = (
            decode_cosign_bundle_header(ctx.cosign_bundle_header)
            if ctx.cosign_bundle_header
            else payload.cosign_bundle
        )
        return verify_cosign_bundle_offline(
            payload.manifest,
            bundle_doc,
            repo.cosign_public_key_pem,
            raw_payload_b64=payload.cosign_payload_b64,
        )
    except CosignVerificationError as exc:
        await write_worm_audit(
            session,
            ctx.auth,
            AuditWriteInput(
                resource_name=repo.slug,
                action="compliance_manifest.ingest",
                outcome="REJECTED",
                details={
                    "cosign_status": exc.status.value,
                    "reason": exc.reason[:200],
                },
            ),
        )
        await session.commit()
        raise


async def ingest_compliance_manifest(
    session: AsyncSession,
    ctx: GovernanceIngestContext,
    payload: ComplianceManifestIngestIn,
) -> ComplianceManifestIngestOut:
    """Ingest metadata-only bundle-manifest.json (schema_version 1, zero source code)."""
    assert_service_role(ctx.auth, INGEST_ROLES)
    repo = await _load_repo(session, ctx.auth.tenant_id, payload.repo_slug)
    try:
        verified = _verify_manifest_with_repo_key(repo, payload, ctx.vault)
    except GovernancePayloadError as exc:
        await write_worm_audit(
            session,
            ctx.auth,
            AuditWriteInput(
                resource_name=repo.slug,
                action="compliance_manifest.ingest",
                outcome="REJECTED",
                details={"reason": str(exc)[:200]},
            ),
        )
        await session.commit()
        raise

    cosign_res = await _verify_manifest_cosign(session, ctx, repo, payload)
    now = datetime.now(UTC)
    parsed = verified.parsed
    record = ComplianceManifest(
        id=uuid.uuid4(),
        tenant_id=ctx.auth.tenant_id,
        repository_id=repo.id,
        schema_version=parsed.schema_version,
        bundle_version=parsed.bundle_version,
        generated_at_utc=verified.generated_at,
        commit_sha=parsed.commit_sha,
        verdict=parsed.verdict,
        signature_status=verified.signature_status.value,
        cosign_status=cosign_res.status.value,
        cosign_bundle_sha256=cosign_res.bundle_sha256,
        manifest_sha256=parsed.manifest_sha256,
        hmac_sha256=parsed.hmac_sha256,
        files_count=len(parsed.files),
        resolved_counts=verified.resolved_counts,
        idempotency_key=ctx.idempotency_key,
        created_at=now,
    )
    session.add(record)
    await session.flush()
    await write_worm_audit(
        session,
        ctx.auth,
        AuditWriteInput(
            resource_name=repo.slug,
            action="compliance_manifest.ingest",
            outcome="ACCEPTED",
            details={
                "bundle_version": record.bundle_version,
                "verdict": record.verdict,
                "signature_status": record.signature_status,
                "cosign_status": cosign_res.status.value,
                "manifest_sha256": record.manifest_sha256,
                "files_count": record.files_count,
            },
        ),
    )
    return ComplianceManifestIngestOut(
        id=record.id,
        repository_id=repo.id,
        repo_slug=repo.slug,
        bundle_version=record.bundle_version,
        verdict=record.verdict,
        signature_status=record.signature_status,
        cosign_status=cosign_res.status.value,
        cosign_bundle_sha256=cosign_res.bundle_sha256,
        manifest_sha256=record.manifest_sha256,
        files_count=record.files_count,
        resolved_counts=dict(record.resolved_counts),
        ingested_at_utc=now,
    )


def _extract_ci_summary_meta(parsed: CiGateResultSchema) -> dict[str, object]:
    summary_meta: dict[str, object] = {}
    if parsed.coverage is not None:
        summary_meta["coverage"] = parsed.coverage
    if parsed.tests is not None:
        summary_meta["tests"] = parsed.tests
    return summary_meta


def _to_msi_decimal(value: float | None) -> tuple[Decimal | None, float | None]:
    if value is None:
        return None, None
    dec = Decimal(f"{value:.2f}")
    return dec, float(dec)


async def ingest_ci_gate(
    session: AsyncSession,
    ctx: GovernanceIngestContext,
    payload: CiGateIngestIn,
) -> CiGateIngestOut:
    """Ingest ci_gate_result.json (schema_version 1.0.0) from qa-11x-ci-adapters."""
    assert_service_role(ctx.auth, INGEST_ROLES)
    repo = await _load_repo(session, ctx.auth.tenant_id, payload.repo_slug)
    parsed = parse_ci_gate_result(payload.ci_gate)
    now = datetime.now(UTC)
    savings = (
        round(parsed.estimated_savings_pct)
        if parsed.estimated_savings_pct is not None
        else None
    )
    msi_decimal, msi_float = _to_msi_decimal(parsed.mutation_msi_pct)
    record = CiGateRun(
        id=uuid.uuid4(),
        tenant_id=ctx.auth.tenant_id,
        repository_id=repo.id,
        schema_version=parsed.schema_version,
        provider=parsed.provider,
        tier=parsed.tier,
        lang=parsed.lang,
        verdict=parsed.verdict,
        exit_code=parsed.exit_code,
        skipped_gates=parsed.skipped_gates,
        blast_plan_tier=parsed.blast_plan_tier,
        estimated_savings_pct=savings,
        graph_status=parsed.graph,
        sarif_path=parsed.sarif_path,
        verdict_sha=parsed.verdict_sha,
        exports=parsed.exports,
        summary_metadata=_extract_ci_summary_meta(parsed),
        mutation_msi_pct=msi_decimal,
        mutation_mode=parsed.mutation_mode,
        idempotency_key=ctx.idempotency_key,
        created_at=now,
    )
    session.add(record)
    await session.flush()
    await write_worm_audit(
        session,
        ctx.auth,
        AuditWriteInput(
            resource_name=repo.slug,
            action="ci_gate.ingest",
            outcome="ACCEPTED",
            details={
                "provider": record.provider,
                "verdict": record.verdict,
                "exit_code": record.exit_code,
                "skipped_gates": record.skipped_gates,
                "mutation_msi_pct": msi_float,
                "mutation_mode": record.mutation_mode,
            },
        ),
    )
    return CiGateIngestOut(
        id=record.id,
        repository_id=repo.id,
        repo_slug=repo.slug,
        provider=record.provider,
        tier=record.tier,
        verdict=record.verdict,
        exit_code=record.exit_code,
        skipped_gates=record.skipped_gates,
        mutation_msi_pct=msi_float,
        mutation_mode=record.mutation_mode,
        ingested_at_utc=now,
    )
