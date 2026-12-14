# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Exact 1:1 canonicalization and cryptographic verification for pr_verdict_attestation.json."""

from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import dataclass
from datetime import UTC, datetime
from decimal import Decimal
from enum import StrEnum
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

_SIGNATURE_KEYS = frozenset({"attestation_sha256", "hmac_sha256"})
_HEX64_PATTERN = r"^[0-9a-f]{64}$"
_GIT_SHA_PATTERN = r"^[0-9a-f]{7,64}$"

Hex64Str = Annotated[str, Field(pattern=_HEX64_PATTERN)]
CoveragePct = Annotated[float, Field(ge=0.0, le=100.0)]


class SignatureStatus(StrEnum):
    """Cryptographic verification verdict for an ingested attestation."""

    VERIFIED_HMAC = "VERIFIED_HMAC"
    VERIFIED_SHA256_ONLY = "VERIFIED_SHA256_ONLY"
    SIGNATURE_MISMATCH = "SIGNATURE_MISMATCH"
    INVALID_SCHEMA = "INVALID_SCHEMA"


class ReleaseGatePayload(BaseModel):
    """Exact release_gate object produced by generate_pr_verdict.py."""

    model_config = ConfigDict(extra="forbid")

    decision: str = Field(min_length=1, max_length=32)
    scope: str = Field(min_length=1, max_length=64)


class DiffCoveragePayload(BaseModel):
    """Exact diff_coverage object produced by generate_pr_verdict.py."""

    model_config = ConfigDict(extra="forbid")

    status: str = Field(min_length=1, max_length=32)
    line_coverage_pct: CoveragePct | None
    branch_coverage_pct: CoveragePct | None


class BreakerHealthPayload(BaseModel):
    """Exact breaker_health object produced by generate_pr_verdict.py."""

    model_config = ConfigDict(extra="forbid")

    blocked: bool
    max_streak: int = Field(ge=0)
    total_oscillations: int = Field(ge=0)


class AttestationCoreSchema(BaseModel):
    """Exact schema_version == 1 core_payload matching pr-verdict-attestation.v1.schema.json (R1)."""

    model_config = ConfigDict(extra="forbid")

    schema_version: Literal[1]
    generated_at_utc: str = Field(min_length=10, max_length=64)
    git_head_sha: str = Field(pattern=_GIT_SHA_PATTERN)
    git_tree_sha: str = Field(pattern=_GIT_SHA_PATTERN)
    worktree_clean: bool
    manifest_sha256: Hex64Str | None
    verdict: Literal["APTO PARA MERGE", "BLOQUEADO"]
    risk_level: Literal["BAJO", "MEDIO", "ALTO"]
    changed_files: list[str]
    ast_dependents: list[str]
    qa_evidence_stages: list[str]
    release_gate: ReleaseGatePayload
    diff_coverage: DiffCoveragePayload
    breaker_health: BreakerHealthPayload
    blocking_reasons: list[str]


class AttestationEnvelopeSchema(AttestationCoreSchema):
    """Full pr_verdict_attestation.json document including signature digests."""

    attestation_sha256: Hex64Str
    hmac_sha256: Hex64Str | None = None


@dataclass(frozen=True, slots=True)
class AttestationVerificationResult:
    """Outcome of schema and cryptographic verification."""

    status: SignatureStatus
    parsed: AttestationEnvelopeSchema | None
    generated_at: datetime | None
    line_coverage_decimal: Decimal | None
    branch_coverage_decimal: Decimal | None
    error_reason: str | None


def canonicalize_core_payload(raw_attestation: dict[str, Any]) -> str:
    """Extract core_payload excluding signature fields and serialize deterministically."""
    core_payload = {
        key: val for key, val in raw_attestation.items() if key not in _SIGNATURE_KEYS
    }
    return json.dumps(
        core_payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )


def _parse_utc_timestamp(ts_raw: str) -> datetime:
    normalized = ts_raw.replace("Z", "+00:00")
    parsed = datetime.fromisoformat(normalized)
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _to_coverage_decimal(value: float | None) -> Decimal | None:
    return Decimal(f"{value:.2f}") if value is not None else None


def _verify_hmac_signature(
    canonical_bytes: bytes,
    provided_hmac: str | None,
    repo_hmac_key: bytes | bytearray,
) -> bool:
    if not provided_hmac:
        return False
    expected = hmac.new(
        bytes(repo_hmac_key),
        canonical_bytes,
        hashlib.sha256,
    ).hexdigest()
    return hmac.compare_digest(expected, provided_hmac)


def _fail_result(
    status: SignatureStatus,
    reason: str,
    parsed: AttestationEnvelopeSchema | None = None,
) -> AttestationVerificationResult:
    return AttestationVerificationResult(
        status=status,
        parsed=parsed,
        generated_at=None,
        line_coverage_decimal=None,
        branch_coverage_decimal=None,
        error_reason=reason,
    )


def verify_attestation(
    raw_attestation: dict[str, Any],
    repo_hmac_key: bytes | bytearray | None = None,
) -> AttestationVerificationResult:
    """Validate schema (R1), canonical SHA-256, and optional per-repo HMAC-SHA256."""
    try:
        envelope = AttestationEnvelopeSchema.model_validate(raw_attestation)
        generated_dt = _parse_utc_timestamp(envelope.generated_at_utc)
    except (ValidationError, ValueError) as exc:
        return _fail_result(SignatureStatus.INVALID_SCHEMA, f"Invalid schema: {exc}")

    canonical_bytes = canonicalize_core_payload(raw_attestation).encode("utf-8")
    expected_sha256 = hashlib.sha256(canonical_bytes).hexdigest()
    if not hmac.compare_digest(expected_sha256, envelope.attestation_sha256):
        return _fail_result(
            SignatureStatus.SIGNATURE_MISMATCH,
            "attestation_sha256 does not match canonical core_payload",
            parsed=envelope,
        )

    status = SignatureStatus.VERIFIED_SHA256_ONLY
    if repo_hmac_key is not None:
        if not _verify_hmac_signature(
            canonical_bytes, envelope.hmac_sha256, repo_hmac_key
        ):
            return _fail_result(
                SignatureStatus.SIGNATURE_MISMATCH,
                "hmac_sha256 missing or invalid for repository key",
                parsed=envelope,
            )
        status = SignatureStatus.VERIFIED_HMAC

    return AttestationVerificationResult(
        status=status,
        parsed=envelope,
        generated_at=generated_dt,
        line_coverage_decimal=_to_coverage_decimal(
            envelope.diff_coverage.line_coverage_pct
        ),
        branch_coverage_decimal=_to_coverage_decimal(
            envelope.diff_coverage.branch_coverage_pct
        ),
        error_reason=None,
    )
