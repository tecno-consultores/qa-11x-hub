# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Unit tests for 1:1 pr_verdict_attestation.json canonicalization and verification."""

from __future__ import annotations

from decimal import Decimal

from conftest import build_signed_attestation

from qa_hub.domain.attestation import (
    SignatureStatus,
    canonicalize_core_payload,
    verify_attestation,
)


def test_verify_attestation_sha256_only_success() -> None:
    att = build_signed_attestation()
    res = verify_attestation(att, repo_hmac_key=None)
    assert res.status == SignatureStatus.VERIFIED_SHA256_ONLY
    assert res.parsed is not None
    assert res.parsed.verdict == "APTO PARA MERGE"
    assert res.line_coverage_decimal == Decimal("97.50")
    assert res.branch_coverage_decimal == Decimal("96.20")
    assert res.generated_at is not None


def test_verify_attestation_hmac_success_and_naive_timestamp() -> None:
    secret = "fake-repo-attestation-hmac-key"
    att = build_signed_attestation(
        hmac_key=secret, verdict="BLOQUEADO", risk_level="ALTO"
    )
    res = verify_attestation(att, repo_hmac_key=secret.encode("utf-8"))
    assert res.status == SignatureStatus.VERIFIED_HMAC
    assert res.parsed is not None
    assert res.parsed.verdict == "BLOQUEADO"

    # Naive timestamp without tzinfo should be coerced cleanly to UTC
    att_naive = dict(att)
    att_naive["generated_at_utc"] = "2026-12-13T12:00:00"
    canonical = canonicalize_core_payload(att_naive)
    import hashlib
    import hmac

    att_naive["attestation_sha256"] = hashlib.sha256(canonical.encode()).hexdigest()
    att_naive["hmac_sha256"] = hmac.new(
        secret.encode(), canonical.encode(), hashlib.sha256
    ).hexdigest()
    res_naive = verify_attestation(att_naive, repo_hmac_key=secret.encode())
    assert res_naive.status == SignatureStatus.VERIFIED_HMAC
    assert res_naive.generated_at is not None
    assert res_naive.generated_at.tzinfo is not None


def test_verify_attestation_rejects_tampered_sha256_and_hmac() -> None:
    secret = "fake-repo-attestation-hmac-key"
    att = build_signed_attestation(hmac_key=secret)

    # Tamper payload without recomputing sha256
    tampered_sha = dict(att)
    tampered_sha["worktree_clean"] = False
    res_sha = verify_attestation(tampered_sha, repo_hmac_key=secret.encode())
    assert res_sha.status == SignatureStatus.SIGNATURE_MISMATCH
    assert "attestation_sha256" in (res_sha.error_reason or "")

    # Valid sha256 but tampered HMAC
    tampered_hmac = dict(att)
    tampered_hmac["hmac_sha256"] = "0" * 64
    res_hmac = verify_attestation(tampered_hmac, repo_hmac_key=secret.encode())
    assert res_hmac.status == SignatureStatus.SIGNATURE_MISMATCH
    assert "hmac_sha256" in (res_hmac.error_reason or "")

    # Valid sha256 but missing HMAC when repo requires it
    no_hmac = build_signed_attestation(hmac_key=None)
    res_missing = verify_attestation(no_hmac, repo_hmac_key=secret.encode())
    assert res_missing.status == SignatureStatus.SIGNATURE_MISMATCH


def test_verify_attestation_invalid_schema_cases() -> None:
    att = build_signed_attestation()
    att["schema_version"] = 2
    assert verify_attestation(att).status == SignatureStatus.INVALID_SCHEMA

    att_extra = build_signed_attestation()
    att_extra["unexpected_field"] = "forbidden"
    assert verify_attestation(att_extra).status == SignatureStatus.INVALID_SCHEMA

    att_bad_date = build_signed_attestation()
    att_bad_date["generated_at_utc"] = "not-a-timestamp"
    assert verify_attestation(att_bad_date).status == SignatureStatus.INVALID_SCHEMA


def test_req_001_manifest_sha256_null_and_nullable_coverage() -> None:  # REQ-001
    att_null = build_signed_attestation(
        manifest_sha256=None, line_coverage=None, branch_coverage=None
    )
    res = verify_attestation(att_null, repo_hmac_key=None)
    assert res.status == SignatureStatus.VERIFIED_SHA256_ONLY
    assert res.parsed is not None
    assert res.parsed.manifest_sha256 is None
    assert res.line_coverage_decimal is None
    assert res.branch_coverage_decimal is None

    bad_manifest = build_signed_attestation(manifest_sha256="NOT-HEX-64")
    assert verify_attestation(bad_manifest).status == SignatureStatus.INVALID_SCHEMA
