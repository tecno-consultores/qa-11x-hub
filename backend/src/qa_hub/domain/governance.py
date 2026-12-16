# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Domain validators for .qa-11x.json v3 metadata, bundle-manifest.json v1, and ci_gate_result.json."""

from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, StrictInt, ValidationError

from qa_hub.domain._sec06 import sanitize_relative_uri, scan_forbidden_node
from qa_hub.domain.attestation import SignatureStatus
from qa_hub.security.sanitize import sanitize_text

_HEX64_PATTERN = r"^[0-9a-f]{64}$"
_MANIFEST_SIG_KEYS = frozenset({"manifest_sha256", "hmac_sha256"})
_VALID_GOV_STATES = frozenset({"enabled", "declined", "legacy_preserved"})

Hex64Str = Annotated[str, Field(pattern=_HEX64_PATTERN)]


class GovernancePayloadError(ValueError):
    """Raised with HTTP 422 when metadata, compliance manifest, or CI gate fails validation."""


class Qa11xMetadataSchema(BaseModel):
    """Validated subset of .qa-11x.json (schemaVersion: 3)."""

    model_config = ConfigDict(extra="allow")

    schemaVersion: StrictInt = Field(ge=3, le=3)
    tier: Literal["starter", "standard", "enterprise"]
    stacks: list[str] = Field(default_factory=list)
    qa11x_version: str | None = Field(default=None, min_length=1, max_length=32)
    ruleZeroEphemeralDocker: bool | None = None
    governanceDocs: dict[str, str] | None = None


@dataclass(frozen=True, slots=True)
class ParsedRepoMetadata:
    """Normalized repository posture update parsed from .qa-11x.json v3."""

    declared_tier: str
    stacks: list[str]
    qa11x_version: str | None


class BundleFileEntrySchema(BaseModel):
    """Single deterministic file entry inside bundle-manifest.json."""

    model_config = ConfigDict(extra="forbid")

    path: str = Field(min_length=1, max_length=240)
    sha256: Hex64Str
    size_bytes: int = Field(ge=0)


class ComplianceManifestSchema(BaseModel):
    """Metadata-only bundle-manifest.json (schema_version: 1) from qa-11x-compliance-bundle."""

    model_config = ConfigDict(extra="forbid")

    schema_version: Literal[1]
    bundle_version: str = Field(min_length=1, max_length=32)
    generated_at_utc: str = Field(min_length=10, max_length=64)
    repository: str = Field(min_length=1, max_length=180)
    commit_sha: str = Field(pattern=r"^(?:[0-9a-fA-F]{7,64}|UNKNOWN|unknown)$")
    verdict: str = Field(min_length=1, max_length=32)
    files: list[BundleFileEntrySchema] = Field(min_length=1)
    manifest_sha256: Hex64Str
    hmac_sha256: Hex64Str | None = None
    resolved_counts: dict[str, int] | None = None


@dataclass(frozen=True, slots=True)
class VerifiedComplianceManifest:
    """Verified metadata-only compliance bundle manifest."""

    parsed: ComplianceManifestSchema
    generated_at: datetime
    signature_status: SignatureStatus
    resolved_counts: dict[str, int]


class CiGateResultSchema(BaseModel):
    """Escaped ci_gate_result.json (schema_version: 1.0.0) emitted by qa-11x-ci-adapters."""

    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["1.0.0"]
    provider: str = Field(min_length=1, max_length=32)
    tier: Literal["starter", "standard", "enterprise"]
    lang: str = Field(min_length=1, max_length=16)
    blast_plan_tier: str | None = Field(default=None, max_length=32)
    estimated_savings_pct: float | None = Field(default=None, ge=0.0, le=100.0)
    graph: str | None = Field(default=None, max_length=32)
    skipped_gates: int = Field(default=0, ge=0)
    sarif_path: str | None = Field(default=None, max_length=240)
    verdict_sha: str | None = Field(default=None, max_length=64)
    exports: str | None = Field(default=None, max_length=240)
    verdict: Literal["PASS", "FAIL", "SKIPPED"]
    exit_code: int = Field(ge=0, le=255)
    coverage: dict[str, Any] | None = None
    tests: dict[str, Any] | None = None
    mutation_msi_pct: float | None = Field(default=None, ge=0.0, le=100.0)
    mutation_mode: Literal["full", "incremental"] | None = None


def _parse_utc(ts_raw: str) -> datetime:
    parsed = datetime.fromisoformat(ts_raw.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _validate_gov_docs(gov_docs: dict[str, str] | None) -> None:
    if not gov_docs:
        return
    invalid = [val for val in gov_docs.values() if val not in _VALID_GOV_STATES]
    if invalid:
        raise GovernancePayloadError(f"Invalid governanceDocs state: {invalid[0]}")


def _normalize_stacks(raw_stacks: list[str]) -> list[str]:
    return sorted({sanitize_text(item, max_len=48) for item in raw_stacks if item})


def parse_repo_metadata(
    raw_metadata: dict[str, Any],
    override_qa11x_version: str | None = None,
) -> ParsedRepoMetadata:
    """Validate .qa-11x.json v3 posture metadata under SEC-06."""
    scan_forbidden_node(raw_metadata, GovernancePayloadError, "metadata")
    try:
        parsed = Qa11xMetadataSchema.model_validate(raw_metadata)
    except ValidationError as exc:
        raise GovernancePayloadError(f"Invalid .qa-11x.json metadata: {exc}") from exc
    if parsed.ruleZeroEphemeralDocker is False:
        raise GovernancePayloadError("ruleZeroEphemeralDocker cannot be false")
    _validate_gov_docs(parsed.governanceDocs)
    raw_ver = override_qa11x_version or parsed.qa11x_version
    return ParsedRepoMetadata(
        declared_tier=parsed.tier,
        stacks=_normalize_stacks(parsed.stacks),
        qa11x_version=sanitize_text(raw_ver, max_len=32) if raw_ver else None,
    )


def _canonical_manifest_bytes(raw_manifest: dict[str, Any]) -> bytes:
    core = {k: v for k, v in raw_manifest.items() if k not in _MANIFEST_SIG_KEYS}
    return json.dumps(
        core, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def _verify_manifest_hmac(
    canonical_bytes: bytes,
    provided_hmac: str | None,
    repo_hmac_key: bytes | bytearray | None,
) -> SignatureStatus:
    if repo_hmac_key is None:
        return SignatureStatus.VERIFIED_SHA256_ONLY
    if not provided_hmac:
        raise GovernancePayloadError(
            "bundle-manifest.json missing required hmac_sha256"
        )
    expected = hmac.new(
        bytes(repo_hmac_key), canonical_bytes, hashlib.sha256
    ).hexdigest()
    if not hmac.compare_digest(expected, provided_hmac):
        raise GovernancePayloadError(
            "bundle-manifest.json hmac_sha256 verification failed"
        )
    return SignatureStatus.VERIFIED_HMAC


def verify_compliance_manifest(
    raw_manifest: dict[str, Any],
    repo_hmac_key: bytes | bytearray | None = None,
) -> VerifiedComplianceManifest:
    """Validate metadata-only bundle-manifest.json (schema_version 1) and seals."""
    scan_forbidden_node(raw_manifest, GovernancePayloadError, "compliance-manifest")
    try:
        parsed = ComplianceManifestSchema.model_validate(raw_manifest)
        generated_at = _parse_utc(parsed.generated_at_utc)
    except (ValidationError, ValueError) as exc:
        raise GovernancePayloadError(f"Invalid bundle-manifest.json: {exc}") from exc

    for entry in parsed.files:
        sanitize_relative_uri(entry.path, GovernancePayloadError, "Bundle file")

    canonical = _canonical_manifest_bytes(raw_manifest)
    expected_sha = hashlib.sha256(canonical).hexdigest()
    if not hmac.compare_digest(expected_sha, parsed.manifest_sha256):
        raise GovernancePayloadError("bundle-manifest.json manifest_sha256 mismatch")

    sig_status = _verify_manifest_hmac(canonical, parsed.hmac_sha256, repo_hmac_key)
    return VerifiedComplianceManifest(
        parsed=parsed,
        generated_at=generated_at,
        signature_status=sig_status,
        resolved_counts=dict(parsed.resolved_counts or {}),
    )


def parse_ci_gate_result(raw_gate: dict[str, Any]) -> CiGateResultSchema:
    """Validate ci_gate_result.json (schema_version 1.0.0) under SEC-06 & SEC-PATH-01."""
    scan_forbidden_node(raw_gate, GovernancePayloadError, "ci-gate")
    try:
        parsed = CiGateResultSchema.model_validate(raw_gate)
    except ValidationError as exc:
        raise GovernancePayloadError(f"Invalid ci_gate_result.json: {exc}") from exc
    if parsed.sarif_path:
        sanitize_relative_uri(parsed.sarif_path, GovernancePayloadError, "CI SARIF")
    return parsed
