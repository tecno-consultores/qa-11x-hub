# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""L08 Mutation hardening tests for cosign.py, attestation.py, and rbac.py (M-05, MSI >= 80%)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import uuid
from datetime import UTC, datetime
from decimal import Decimal
from typing import Any

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa

from qa_hub.domain.attestation import (
    SignatureStatus,
    canonicalize_core_payload,
    verify_attestation,
)
from qa_hub.domain.cosign import (
    CosignKeyValidationError,
    CosignStatus,
    CosignVerificationError,
    CosignVerificationResult,
    compute_public_key_sha256,
    decode_cosign_bundle_header,
    validate_cosign_public_key_pem,
    verify_cosign_bundle_offline,
)
from qa_hub.security.rbac import (
    ADMIN_ROLES,
    INGEST_ROLES,
    READ_ROLES,
    AuthContext,
    AuthorizationError,
    Role,
    assert_service_role,
    hash_api_token,
    token_prefix,
)


def _pem_public(private_key: Any) -> str:
    return (
        private_key.public_key()
        .public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        .decode("utf-8")
    )


def _pem_private(private_key: Any) -> str:
    return private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")


def _make_valid_attestation(
    *,
    generated_at: str = "2026-12-18T12:00:00Z",
    note: str = "señal-utf8",
    hmac_key: bytes | None = None,
    line_cov: float | None = 98.5,
    branch_cov: float | None = 96.2,
) -> dict[str, Any]:
    core: dict[str, Any] = {
        "schema_version": 1,
        "generated_at_utc": generated_at,
        "git_head_sha": "a" * 40,
        "git_tree_sha": "b" * 40,
        "worktree_clean": True,
        "manifest_sha256": None,
        "verdict": "APTO PARA MERGE",
        "risk_level": "BAJO",
        "changed_files": [note],
        "ast_dependents": [],
        "qa_evidence_stages": ["lint", "unit"],
        "release_gate": {"decision": "GO", "scope": "full"},
        "diff_coverage": {
            "status": "PASS",
            "line_coverage_pct": line_cov,
            "branch_coverage_pct": branch_cov,
        },
        "breaker_health": {"blocked": False, "max_streak": 0, "total_oscillations": 0},
        "blocking_reasons": [],
    }
    canonical = json.dumps(
        core, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    doc: dict[str, Any] = {
        **core,
        "attestation_sha256": hashlib.sha256(canonical).hexdigest(),
    }
    if hmac_key is not None:
        doc["hmac_sha256"] = hmac.new(hmac_key, canonical, hashlib.sha256).hexdigest()
    return doc


def _sign_msg_sig_bundle(
    priv: Any,
    raw_bytes: bytes,
    *,
    algorithm: str = "SHA2_256",
    hasher: Any = hashlib.sha256,
    ec_hash: Any = hashes.SHA256(),
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    digest_b64 = base64.b64encode(hasher(raw_bytes).digest()).decode("ascii")
    if isinstance(priv, ed25519.Ed25519PrivateKey):
        sig = priv.sign(raw_bytes)
    else:
        sig = priv.sign(raw_bytes, ec.ECDSA(ec_hash))
    bundle: dict[str, Any] = {
        "mediaType": "application/vnd.dev.sigstore.bundle+json;version=0.2",
        "messageSignature": {
            "messageDigest": {"algorithm": algorithm, "digest": digest_b64},
            "signature": base64.b64encode(sig).decode("ascii"),
        },
    }
    if extra:
        bundle.update(extra)
    return bundle


def _dsse_pae_ref(payload_type: str, payload: bytes) -> bytes:
    pt = payload_type.encode("utf-8")
    return (
        b"DSSEv1 "
        + str(len(pt)).encode("ascii")
        + b" "
        + pt
        + b" "
        + str(len(payload)).encode("ascii")
        + b" "
        + payload
    )


def _sign_dsse_bundle(
    priv: Any,
    artifact_doc: dict[str, Any],
    *,
    payload_type: str = "application/vnd.in-toto+json",
    ec_hash: Any = hashes.SHA256(),
    prepend_non_dict: bool = False,
) -> dict[str, Any]:
    raw_payload = json.dumps(
        artifact_doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    pae = _dsse_pae_ref(payload_type, raw_payload)
    if isinstance(priv, ed25519.Ed25519PrivateKey):
        sig = priv.sign(pae)
    else:
        sig = priv.sign(pae, ec.ECDSA(ec_hash))
    sigs: list[Any] = [{"sig": base64.b64encode(sig).decode("ascii")}]
    if prepend_non_dict:
        sigs = ["ignored-entry", *sigs]
    return {
        "dsseEnvelope": {
            "payloadType": payload_type,
            "payload": base64.b64encode(raw_payload).decode("ascii"),
            "signatures": sigs,
        }
    }


def test_rbac_exact_boundaries_and_utf8_hash() -> None:
    """Kills mutants in hash_api_token, token_prefix, and assert_service_role."""
    utf8_token = "tökén-11x-🔐"
    assert (
        hash_api_token(utf8_token)
        == hashlib.sha256(utf8_token.encode("utf-8")).hexdigest()
    )
    assert token_prefix("12345678") == "12345678"
    assert token_prefix("123456789") == "12345678"
    assert token_prefix("1234567") == "1234"
    assert token_prefix("123") == "123"
    assert READ_ROLES == frozenset({Role.OWNER, Role.AUDITOR})
    assert INGEST_ROLES == frozenset({Role.OWNER, Role.INGESTOR})
    assert ADMIN_ROLES == frozenset({Role.OWNER})

    auth = AuthContext(
        token_id=uuid.uuid4(),
        tenant_id=uuid.uuid4(),
        tenant_slug="acme",
        tenant_name="Acme",
        role=Role.AUDITOR,
        actor_name="aud",
    )
    assert_service_role(auth, READ_ROLES)
    with pytest.raises(
        AuthorizationError,
        match=r"^Role 'auditor' is not authorized for this operation$",
    ):
        assert_service_role(auth, ADMIN_ROLES)


def test_attestation_canonicalization_timestamps_and_exact_errors() -> None:
    """Kills mutants in canonicalize_core_payload, _parse_utc_timestamp, and verify_attestation."""
    doc = _make_valid_attestation(
        generated_at="2026-12-18T12:00:00",
        note="ñandú-utf8",
        hmac_key=b"secret-key-32-bytes-minimum-size",
    )
    canon = canonicalize_core_payload(doc)
    assert '"ñandú-utf8"' in canon
    assert ": " not in canon
    assert ", " not in canon
    assert "attestation_sha256" not in canon
    assert "hmac_sha256" not in canon
    assert canon.index('"ast_dependents"') < canon.index('"blocking_reasons"')

    res_naive = verify_attestation(doc, b"secret-key-32-bytes-minimum-size")
    assert res_naive.status is SignatureStatus.VERIFIED_HMAC
    assert res_naive.generated_at == datetime(2026, 12, 18, 12, 0, 0, tzinfo=UTC)
    assert res_naive.line_coverage_decimal == Decimal("98.50")
    assert res_naive.branch_coverage_decimal == Decimal("96.20")
    assert res_naive.error_reason is None

    doc_offset = _make_valid_attestation(
        generated_at="2026-12-18T08:00:00-04:00",
        line_cov=None,
        branch_cov=None,
    )
    res_offset = verify_attestation(doc_offset)
    assert res_offset.status is SignatureStatus.VERIFIED_SHA256_ONLY
    assert res_offset.generated_at == datetime(2026, 12, 18, 12, 0, 0, tzinfo=UTC)
    assert res_offset.line_coverage_decimal is None
    assert res_offset.branch_coverage_decimal is None

    doc_z = _make_valid_attestation(generated_at="2026-12-18T12:00:00Z")
    res_z = verify_attestation(doc_z)
    assert res_z.generated_at == datetime(2026, 12, 18, 12, 0, 0, tzinfo=UTC)

    bad_schema = {**doc_z, "schema_version": 2}
    res_bad = verify_attestation(bad_schema)
    assert res_bad.status is SignatureStatus.INVALID_SCHEMA
    assert res_bad.parsed is None
    assert res_bad.generated_at is None
    assert res_bad.line_coverage_decimal is None
    assert res_bad.branch_coverage_decimal is None
    assert res_bad.error_reason is not None
    assert res_bad.error_reason.startswith("Invalid schema: ")

    bad_sha = {**doc_z, "attestation_sha256": "0" * 64}
    res_sha = verify_attestation(bad_sha)
    assert res_sha.status is SignatureStatus.SIGNATURE_MISMATCH
    assert res_sha.parsed is not None
    assert res_sha.generated_at is None
    assert (
        res_sha.error_reason
        == "attestation_sha256 does not match canonical core_payload"
    )

    res_no_hmac = verify_attestation(doc_z, b"secret-key-32-bytes-minimum-size")
    assert res_no_hmac.status is SignatureStatus.SIGNATURE_MISMATCH
    assert res_no_hmac.parsed is not None
    assert (
        res_no_hmac.error_reason == "hmac_sha256 missing or invalid for repository key"
    )

    bad_hmac = {**doc, "hmac_sha256": "f" * 64}
    res_bad_hmac = verify_attestation(bad_hmac, b"secret-key-32-bytes-minimum-size")
    assert res_bad_hmac.status is SignatureStatus.SIGNATURE_MISMATCH
    assert (
        res_bad_hmac.error_reason == "hmac_sha256 missing or invalid for repository key"
    )


def test_cosign_key_and_header_validation_exact_errors() -> None:
    """Kills mutants in validate_cosign_public_key_pem, compute_public_key_sha256, decode_cosign_bundle_header."""
    ec_priv = ec.generate_private_key(ec.SECP256R1())
    ec_pub = _pem_public(ec_priv)
    rsa_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    normalized = validate_cosign_public_key_pem(f"  {ec_pub}  \n\n")
    assert normalized == ec_pub.strip() + "\n"
    assert (
        compute_public_key_sha256(normalized)
        == hashlib.sha256(normalized.encode("utf-8")).hexdigest()
    )

    with pytest.raises(
        CosignKeyValidationError,
        match=r"^Cosign public key PEM is empty or exceeds 4 KiB$",
    ):
        validate_cosign_public_key_pem("   ")

    with pytest.raises(
        CosignKeyValidationError,
        match=r"^Cosign public key PEM is empty or exceeds 4 KiB$",
    ):
        validate_cosign_public_key_pem("A" * 4097)

    # Boundary: exactly 4096 bytes does NOT trigger size limit, triggers missing header
    with pytest.raises(
        CosignKeyValidationError,
        match=r"^Cosign key must be a PEM-encoded PUBLIC KEY$",
    ):
        validate_cosign_public_key_pem("A" * 4096)

    with pytest.raises(
        CosignKeyValidationError,
        match=r"^SEC-06: private key material is forbidden; register a PEM public key only$",
    ):
        validate_cosign_public_key_pem(_pem_private(ec_priv).lower())

    with pytest.raises(
        CosignKeyValidationError,
        match=r"^Invalid Cosign public key PEM: ",
    ):
        validate_cosign_public_key_pem(
            "-----BEGIN PUBLIC KEY-----\nnot-valid\n-----END PUBLIC KEY-----"
        )

    with pytest.raises(
        CosignKeyValidationError,
        match=r"^Unsupported Cosign public key algorithm; require ECDSA or Ed25519$",
    ):
        validate_cosign_public_key_pem(_pem_public(rsa_priv))

    # Header decoding
    valid_hdr = base64.b64encode(b'{"ok":true}').decode("ascii")
    assert decode_cosign_bundle_header(f"  {valid_hdr} \n") == {"ok": True}

    with pytest.raises(
        CosignVerificationError,
        match=r"^X-QA11X-Cosign-Bundle header is empty or oversized$",
    ) as empty_exc:
        decode_cosign_bundle_header("  ")
    assert empty_exc.value.status is CosignStatus.INVALID_COSIGN
    assert (
        empty_exc.value.reason == "X-QA11X-Cosign-Bundle header is empty or oversized"
    )

    with pytest.raises(
        CosignVerificationError,
        match=r"^X-QA11X-Cosign-Bundle header is empty or oversized$",
    ):
        decode_cosign_bundle_header("A" * 65537)

    # Exactly 65536 chars is accepted by size gate and reaches base64/JSON parsing
    pad_json = json.dumps({"p": "x" * 49000}).encode("utf-8")
    pad_b64 = base64.b64encode(pad_json).decode("ascii")
    assert len(pad_b64) <= 65536
    assert "p" in decode_cosign_bundle_header(pad_b64)

    for bad_hdr in (
        "not!base64!",
        base64.b64encode(b"\xff\xfe").decode("ascii"),
        base64.b64encode(b'{"a":1,"a":2}').decode("ascii"),
    ):
        with pytest.raises(
            CosignVerificationError, match=r"^Malformed X-QA11X-Cosign-Bundle: "
        ):
            decode_cosign_bundle_header(bad_hdr)

    arr_hdr = base64.b64encode(b"[1,2]").decode("ascii")
    with pytest.raises(
        CosignVerificationError, match=r"^Cosign bundle must be a JSON object$"
    ):
        decode_cosign_bundle_header(arr_hdr)


def test_cosign_message_signature_variants_and_raw_payload() -> None:
    """Kills mutants in _candidate_artifact_bytes, _extract_message_digest_spec, _resolve_verified_raw_payload."""
    ec384 = ec.generate_private_key(ec.SECP384R1())
    ec521 = ec.generate_private_key(ec.SECP521R1())
    ed_priv = ed25519.Ed25519PrivateKey.generate()
    artifact = {"z_key": "ñandú", "a_key": 1}

    # Test all 6 candidate serializations + lowercase algorithm normalization + non-ASCII bundle hash
    compact_sorted = json.dumps(
        artifact, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    pretty_sorted = json.dumps(
        artifact, sort_keys=True, indent=2, ensure_ascii=False
    ).encode("utf-8")
    pretty_ordered = json.dumps(artifact, indent=2, ensure_ascii=False).encode("utf-8")
    for raw in (
        compact_sorted,
        compact_sorted + b"\n",
        pretty_sorted + b"\n",
        pretty_sorted,
        pretty_ordered + b"\n",
        pretty_ordered,
    ):
        bundle = _sign_msg_sig_bundle(
            ed_priv,
            raw,
            algorithm="sha2_256",
            extra={"note": "ñ-bundle"},
        )
        res = verify_cosign_bundle_offline(artifact, bundle, _pem_public(ed_priv))
        expected_sha = hashlib.sha256(
            json.dumps(
                bundle, sort_keys=True, separators=(",", ":"), ensure_ascii=False
            ).encode("utf-8")
        ).hexdigest()
        assert res == CosignVerificationResult(
            status=CosignStatus.VERIFIED_COSIGN,
            bundle_sha256=expected_sha,
        )

    # SHA-384 and SHA-512 algorithms
    for priv, alg, hfn, chash in (
        (ec384, "SHA2_384", hashlib.sha384, hashes.SHA384()),
        (ec384, "SHA384", hashlib.sha384, hashes.SHA384()),
        (ec521, "SHA2_512", hashlib.sha512, hashes.SHA512()),
        (ec521, "SHA512", hashlib.sha512, hashes.SHA512()),
    ):
        bundle = _sign_msg_sig_bundle(
            priv, compact_sorted, algorithm=alg, hasher=hfn, ec_hash=chash
        )
        res = verify_cosign_bundle_offline(artifact, bundle, _pem_public(priv))
        assert res.status is CosignStatus.VERIFIED_COSIGN

    # Exact raw_payload_b64 with custom spacing (only verifiable via raw_bytes path)
    custom_raw = b'{  "z_key" : "\xc3\xb1and\xc3\xba" , "a_key" : 1  }'
    bundle_raw = _sign_msg_sig_bundle(ed_priv, custom_raw, algorithm="SHA256")
    res_raw = verify_cosign_bundle_offline(
        artifact,
        bundle_raw,
        _pem_public(ed_priv),
        raw_payload_b64=base64.b64encode(custom_raw).decode("ascii"),
    )
    assert res_raw.status is CosignStatus.VERIFIED_COSIGN

    # Negative raw_payload_b64 cases
    with pytest.raises(
        CosignVerificationError, match=r"^Invalid cosign_payload_b64 JSON: "
    ):
        verify_cosign_bundle_offline(
            artifact,
            bundle_raw,
            _pem_public(ed_priv),
            raw_payload_b64=base64.b64encode(b"\xff").decode("ascii"),
        )
    with pytest.raises(
        CosignVerificationError,
        match=r"^cosign_payload_b64 does not match submitted artifact JSON$",
    ):
        verify_cosign_bundle_offline(
            artifact,
            bundle_raw,
            _pem_public(ed_priv),
            raw_payload_b64=base64.b64encode(b'{"a_key":2}').decode("ascii"),
        )


def test_cosign_error_paths_and_dsse_variants() -> None:
    """Kills mutants in _verify_message_signature, _dsse_pae, _verify_dsse_envelope, verify_cosign_bundle_offline."""
    ec256 = ec.generate_private_key(ec.SECP256R1())
    ec384 = ec.generate_private_key(ec.SECP384R1())
    ec521 = ec.generate_private_key(ec.SECP521R1())
    secp256k1 = ec.generate_private_key(ec.SECP256K1())
    ed_priv = ed25519.Ed25519PrivateKey.generate()
    artifact = {"verdict": "APTO PARA MERGE", "label": "ñ"}
    pem256 = _pem_public(ec256)

    # UNSIGNED vs missing bundle fail-closed vs missing repo key
    assert verify_cosign_bundle_offline(
        artifact, None, None
    ) == CosignVerificationResult(status=CosignStatus.UNSIGNED, bundle_sha256=None)

    with pytest.raises(
        CosignVerificationError,
        match=r"^Cosign bundle is required for repositories with a registered cosign_public_key_pem$",
    ):
        verify_cosign_bundle_offline(artifact, None, pem256)

    with pytest.raises(
        CosignVerificationError,
        match=r"^Repository has no registered cosign_public_key_pem for Cosign verification$",
    ):
        verify_cosign_bundle_offline(artifact, {"messageSignature": {}}, None)

    with pytest.raises(
        CosignVerificationError,
        match=r"^Cosign bundle must contain messageSignature or dsseEnvelope$",
    ):
        verify_cosign_bundle_offline(artifact, {"other": {}}, pem256)

    # messageSignature field errors
    with pytest.raises(
        CosignVerificationError,
        match=r"^Cosign bundle missing messageSignature\.messageDigest$",
    ):
        verify_cosign_bundle_offline(artifact, {"messageSignature": {}}, pem256)

    with pytest.raises(
        CosignVerificationError, match=r"^Unsupported Cosign digest algorithm 'MD5'$"
    ):
        verify_cosign_bundle_offline(
            artifact,
            {"messageSignature": {"messageDigest": {"algorithm": "md5"}}},
            pem256,
        )

    with pytest.raises(
        CosignVerificationError,
        match=r"^Missing base64 field 'messageDigest\.digest' in Cosign bundle$",
    ):
        verify_cosign_bundle_offline(
            artifact,
            {
                "messageSignature": {
                    "messageDigest": {"algorithm": "SHA2_256", "digest": "   "}
                }
            },
            pem256,
        )

    with pytest.raises(
        CosignVerificationError,
        match=r"^Missing base64 field 'messageSignature\.signature' in Cosign bundle$",
    ):
        verify_cosign_bundle_offline(
            artifact,
            {
                "messageSignature": {
                    "messageDigest": {
                        "algorithm": "SHA2_256",
                        "digest": base64.b64encode(b"x" * 32).decode("ascii"),
                    },
                    "signature": 123,
                }
            },
            pem256,
        )

    with pytest.raises(
        CosignVerificationError,
        match=r"^Invalid base64 in 'messageSignature\.signature': ",
    ):
        verify_cosign_bundle_offline(
            artifact,
            {
                "messageSignature": {
                    "messageDigest": {
                        "algorithm": "SHA2_256",
                        "digest": base64.b64encode(b"x" * 32).decode("ascii"),
                    },
                    "signature": "bad!b64!",
                }
            },
            pem256,
        )

    # Valid digest + wrong signature -> exact mismatch error
    raw_ok = json.dumps(
        artifact, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    wrong_sig_bundle = _sign_msg_sig_bundle(ed_priv, raw_ok)
    with pytest.raises(
        CosignVerificationError,
        match=r"^Cosign messageSignature digest or cryptographic signature mismatch$",
    ):
        verify_cosign_bundle_offline(artifact, wrong_sig_bundle, pem256)

    # DSSE valid paths across Ed25519 + P-256/P-384/P-521 + non-dict skip + non-ASCII payloadType
    for priv, ec_hash in (
        (ed_priv, hashes.SHA256()),
        (ec256, hashes.SHA256()),
        (ec384, hashes.SHA384()),
        (ec521, hashes.SHA512()),
    ):
        dsse_ok = _sign_dsse_bundle(
            priv,
            artifact,
            payload_type="application/vnd.in-toto+json;ñ",
            ec_hash=ec_hash,
            prepend_non_dict=True,
        )
        res = verify_cosign_bundle_offline(artifact, dsse_ok, _pem_public(priv))
        assert res.status is CosignStatus.VERIFIED_COSIGN

    # DSSE error paths
    for bad_dsse in (
        {"payloadType": 123, "signatures": [{"sig": "AA=="}]},
        {"payloadType": "application/json", "signatures": "nope"},
        {"payloadType": "application/json", "signatures": []},
    ):
        with pytest.raises(
            CosignVerificationError,
            match=r"^Invalid DSSE envelope structure in Cosign bundle$",
        ):
            verify_cosign_bundle_offline(artifact, {"dsseEnvelope": bad_dsse}, pem256)

    with pytest.raises(CosignVerificationError, match=r"^Invalid DSSE payload JSON: "):
        verify_cosign_bundle_offline(
            artifact,
            {
                "dsseEnvelope": {
                    "payloadType": "application/json",
                    "payload": base64.b64encode(b'{"a":1,"a":2}').decode("ascii"),
                    "signatures": [{"sig": "AA=="}],
                }
            },
            pem256,
        )

    with pytest.raises(
        CosignVerificationError,
        match=r"^DSSE envelope payload does not match artifact JSON$",
    ):
        verify_cosign_bundle_offline(
            artifact,
            {
                "dsseEnvelope": {
                    "payloadType": "application/json",
                    "payload": base64.b64encode(b'{"other":1}').decode("ascii"),
                    "signatures": [{"sig": "AA=="}],
                }
            },
            pem256,
        )

    dsse_k1 = _sign_dsse_bundle(ec256, artifact)
    with pytest.raises(
        CosignVerificationError,
        match=r"^Unsupported ECDSA curve 'secp256k1' for DSSE verification$",
    ):
        verify_cosign_bundle_offline(artifact, dsse_k1, _pem_public(secp256k1))

    with pytest.raises(
        CosignVerificationError,
        match=r"^DSSE envelope cryptographic signature verification failed$",
    ):
        verify_cosign_bundle_offline(artifact, dsse_k1, _pem_public(ed_priv))

    with pytest.raises(
        CosignVerificationError,
        match=r"^Missing base64 field 'dsseEnvelope\.signatures\[\]\.sig' in Cosign bundle$",
    ):
        verify_cosign_bundle_offline(
            artifact,
            {
                "dsseEnvelope": {
                    "payloadType": "application/json",
                    "payload": base64.b64encode(raw_ok).decode("ascii"),
                    "signatures": [{}],
                }
            },
            pem256,
        )
