# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""v1.2.0 unit tests: Consumer-First mutation, pure-Python Cosign, and trend analytics.

Covers REQ-001, REQ-002, REQ-003, REQ-004, and REQ-006.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import uuid
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from conftest import InMemoryCache, build_signed_attestation, make_vault_key_b64
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from httpx import ASGITransport, AsyncClient

from qa_hub.config import Settings
from qa_hub.db.models import (
    Attestation,
    CiGateRun,
    FleetSnapshot,
    Repository,
    SarifFinding,
)
from qa_hub.domain.cosign import (
    CosignKeyValidationError,
    CosignStatus,
    CosignVerificationError,
    compute_public_key_sha256,
    decode_cosign_bundle_header,
    validate_cosign_public_key_pem,
    verify_cosign_bundle_offline,
)
from qa_hub.domain.fleet_lock import FleetLockValidationError
from qa_hub.domain.governance import GovernancePayloadError, parse_ci_gate_result
from qa_hub.domain.sarif import SarifFindingMeta
from qa_hub.main import AppOverrides, create_app
from qa_hub.schemas.ingest import (
    AttestationIngestIn,
    CiGateIngestIn,
    ComplianceManifestIngestIn,
    FleetLockIngestIn,
)
from qa_hub.schemas.repository import RepositoryCreate
from qa_hub.schemas.trends import (
    CoverageMsiTrendOut,
    FleetDriftTrendOut,
    SarifMttrTrendOut,
    TrendsSummaryOut,
)
from qa_hub.security.rbac import AuthContext
from qa_hub.security.vault import VaultService
from qa_hub.services.governance_ingest_service import (
    GovernanceIngestContext,
    ingest_ci_gate,
    ingest_compliance_manifest,
    sync_sarif_findings,
)
from qa_hub.services.ingest_service import (
    IngestContext,
    ingest_attestation,
    ingest_fleet_lock,
)
from qa_hub.services.repo_service import (
    CosignKeyCommand,
    ResourceNotFoundError,
    create_repository,
    update_repository_cosign_key,
)
from qa_hub.services.trends_service import (
    get_coverage_msi_trend,
    get_fleet_drift_trend,
    get_sarif_mttr_trend,
    get_trends_summary,
)


def _generate_ec_keypair() -> tuple[ec.EllipticCurvePrivateKey, str, str]:
    priv = ec.generate_private_key(ec.SECP256R1())
    pub_pem = (
        priv.public_key()
        .public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        .decode("utf-8")
    )
    priv_pem = priv.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode("utf-8")
    return priv, pub_pem, priv_pem


def _sign_ec_bundle(
    priv: ec.EllipticCurvePrivateKey, raw_bytes: bytes
) -> dict[str, Any]:
    digest = hashlib.sha256(raw_bytes).digest()
    sig = priv.sign(raw_bytes, ec.ECDSA(hashes.SHA256()))
    return {
        "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
        "verificationMaterial": {"publicKey": {"hint": "test-p256"}},
        "messageSignature": {
            "messageDigest": {
                "algorithm": "SHA2_256",
                "digest": base64.b64encode(digest).decode("ascii"),
            },
            "signature": base64.b64encode(sig).decode("ascii"),
        },
    }


def _sign_ec_dsse_bundle(
    priv: ec.EllipticCurvePrivateKey,
    payload_doc: dict[str, Any],
    hash_alg: hashes.HashAlgorithm,
) -> dict[str, Any]:
    payload_bytes = json.dumps(
        payload_doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    pt = "application/vnd.in-toto+json"
    pt_b = pt.encode("utf-8")
    pae = (
        b"DSSEv1 "
        + str(len(pt_b)).encode("ascii")
        + b" "
        + pt_b
        + b" "
        + str(len(payload_bytes)).encode("ascii")
        + b" "
        + payload_bytes
    )
    sig = priv.sign(pae, ec.ECDSA(hash_alg))
    return {
        "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
        "dsseEnvelope": {
            "payloadType": pt,
            "payload": base64.b64encode(payload_bytes).decode("ascii"),
            "signatures": [{"sig": base64.b64encode(sig).decode("ascii")}],
        },
    }


def _sign_ed25519_dsse_bundle(
    priv: ed25519.Ed25519PrivateKey, payload_doc: dict[str, Any]
) -> dict[str, Any]:
    payload_bytes = json.dumps(
        payload_doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    pt = "application/vnd.in-toto+json"
    pt_b = pt.encode("utf-8")
    pae = (
        b"DSSEv1 "
        + str(len(pt_b)).encode("ascii")
        + b" "
        + pt_b
        + b" "
        + str(len(payload_bytes)).encode("ascii")
        + b" "
        + payload_bytes
    )
    sig = priv.sign(pae)
    return {
        "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
        "dsseEnvelope": {
            "payloadType": pt,
            "payload": base64.b64encode(payload_bytes).decode("ascii"),
            "signatures": [{"sig": base64.b64encode(sig).decode("ascii")}],
        },
    }


def _mock_session_with_repo(repo: Repository | None) -> MagicMock:
    session = MagicMock()
    session.sync_session.info = {}
    session.add = MagicMock()
    session.flush = AsyncMock()
    session.commit = AsyncMock()

    async def _exec(stmt: Any, params: Any = None) -> Any:
        _ = params
        res = MagicMock()
        sql = str(stmt)
        if "audit_log_worm" in sql:
            res.first.return_value = None
            res.scalar.return_value = None
            res.scalar_one_or_none.return_value = None
            res.scalars.return_value.first.return_value = None
            return res
        res.scalar_one_or_none.return_value = repo
        return res

    session.execute = AsyncMock(side_effect=_exec)
    return session


# --- REQ-001: Consumer-First mutation ingestion ---


def test_ci_gate_mutation_fields_optional_and_bounded() -> None:
    base = {
        "schema_version": "1.0.0",
        "provider": "github",
        "tier": "enterprise",
        "lang": "en",
        "verdict": "PASS",
        "exit_code": 0,
    }
    parsed_legacy = parse_ci_gate_result(base)
    assert parsed_legacy.mutation_msi_pct is None
    assert parsed_legacy.mutation_mode is None

    parsed_mut = parse_ci_gate_result(
        {**base, "mutation_msi_pct": 88.5, "mutation_mode": "incremental"}
    )
    assert parsed_mut.mutation_msi_pct == 88.5
    assert parsed_mut.mutation_mode == "incremental"

    with pytest.raises(GovernancePayloadError):
        parse_ci_gate_result({**base, "mutation_msi_pct": 101.0})

    with pytest.raises(GovernancePayloadError):
        parse_ci_gate_result({**base, "mutation_msi_pct": -0.1})

    with pytest.raises(GovernancePayloadError):
        parse_ci_gate_result({**base, "mutation_mode": "partial"})

    with pytest.raises(GovernancePayloadError):
        parse_ci_gate_result({**base, "unknown_extra_field": 1})


# --- REQ-003: Pure-Python Cosign verification & SEC-06 private-key rejection ---


def test_cosign_public_key_validation_and_sec06_private_key_rejection() -> None:
    _priv, pub_pem, priv_pem = _generate_ec_keypair()
    normalized = validate_cosign_public_key_pem(pub_pem)
    assert normalized.endswith("\n")
    assert len(compute_public_key_sha256(normalized)) == 64

    ed_priv = ed25519.Ed25519PrivateKey.generate()
    ed_pub_pem = (
        ed_priv.public_key()
        .public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        .decode("utf-8")
    )
    assert "BEGIN PUBLIC KEY" in validate_cosign_public_key_pem(ed_pub_pem)

    with pytest.raises(CosignKeyValidationError, match="SEC-06"):
        validate_cosign_public_key_pem(priv_pem)

    with pytest.raises(CosignKeyValidationError):
        validate_cosign_public_key_pem("   ")

    with pytest.raises(CosignKeyValidationError):
        validate_cosign_public_key_pem("not-a-pem")

    with pytest.raises(CosignKeyValidationError):
        validate_cosign_public_key_pem(
            "-----BEGIN PUBLIC KEY-----\nBAD\n-----END PUBLIC KEY-----"
        )

    rsa_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    rsa_pub = (
        rsa_priv.public_key()
        .public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        .decode("utf-8")
    )
    with pytest.raises(CosignKeyValidationError, match="Unsupported"):
        validate_cosign_public_key_pem(rsa_pub)


def test_cosign_offline_verification_ecdsa_ed25519_dsse_and_fail_closed() -> None:
    priv, pub_pem, _ = _generate_ec_keypair()
    att = build_signed_attestation()
    pretty_bytes = (json.dumps(att, indent=2, sort_keys=True) + "\n").encode("utf-8")
    bundle = _sign_ec_bundle(priv, pretty_bytes)

    # Unsigned passes cleanly only when repository has no registered Cosign key
    unsigned = verify_cosign_bundle_offline(att, None, None)
    assert unsigned.status == CosignStatus.UNSIGNED
    assert unsigned.bundle_sha256 is None

    # Signature stripping fails closed when repo has a registered Cosign public key
    with pytest.raises(CosignVerificationError, match="Cosign bundle is required"):
        verify_cosign_bundle_offline(att, None, pub_pem)

    # Valid ECDSA P-256 messageSignature
    verified = verify_cosign_bundle_offline(att, bundle, pub_pem)
    assert verified.status == CosignStatus.VERIFIED_COSIGN
    assert verified.bundle_sha256 is not None
    assert len(verified.bundle_sha256) == 64

    # Valid with explicit raw_payload_b64
    raw_b64 = base64.b64encode(pretty_bytes).decode("ascii")
    verified_raw = verify_cosign_bundle_offline(
        att, bundle, pub_pem, raw_payload_b64=raw_b64
    )
    assert verified_raw.status == CosignStatus.VERIFIED_COSIGN

    # Mismatched raw_payload_b64 fails closed
    other_b64 = base64.b64encode(b'{"other":1}').decode("ascii")
    with pytest.raises(CosignVerificationError, match="does not match"):
        verify_cosign_bundle_offline(att, bundle, pub_pem, raw_payload_b64=other_b64)

    # Invalid JSON in raw_payload_b64 fails closed
    bad_json_b64 = base64.b64encode(b"{not-json").decode("ascii")
    with pytest.raises(CosignVerificationError, match="Invalid cosign_payload_b64"):
        verify_cosign_bundle_offline(att, bundle, pub_pem, raw_payload_b64=bad_json_b64)

    # Missing repo public key fails closed
    with pytest.raises(CosignVerificationError, match="no registered"):
        verify_cosign_bundle_offline(att, bundle, None)

    # Tampered artifact fails closed
    tampered = {**att, "verdict": "BLOQUEADO"}
    with pytest.raises(CosignVerificationError):
        verify_cosign_bundle_offline(tampered, bundle, pub_pem)

    # Wrong key fails closed
    _priv2, pub_pem2, _ = _generate_ec_keypair()
    with pytest.raises(CosignVerificationError):
        verify_cosign_bundle_offline(att, bundle, pub_pem2)

    # Malformed bundle structures fail closed
    with pytest.raises(CosignVerificationError):
        verify_cosign_bundle_offline(att, {"mediaType": "empty"}, pub_pem)
    with pytest.raises(CosignVerificationError):
        verify_cosign_bundle_offline(att, {"messageSignature": {}}, pub_pem)
    with pytest.raises(CosignVerificationError):
        verify_cosign_bundle_offline(
            att,
            {
                "messageSignature": {
                    "messageDigest": {"algorithm": "MD5", "digest": "AA=="}
                }
            },
            pub_pem,
        )

    # Ed25519 DSSE envelope verification + tamper rejection
    ed_priv = ed25519.Ed25519PrivateKey.generate()
    ed_pub = (
        ed_priv.public_key()
        .public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        .decode("utf-8")
    )
    dsse_bundle = _sign_ed25519_dsse_bundle(ed_priv, att)
    dsse_ok = verify_cosign_bundle_offline(att, dsse_bundle, ed_pub)
    assert dsse_ok.status == CosignStatus.VERIFIED_COSIGN

    with pytest.raises(CosignVerificationError):
        verify_cosign_bundle_offline(tampered, dsse_bundle, ed_pub)
    with pytest.raises(CosignVerificationError):
        verify_cosign_bundle_offline(
            att, {"dsseEnvelope": {"payloadType": "x"}}, ed_pub
        )
    with pytest.raises(CosignVerificationError):
        verify_cosign_bundle_offline(
            att,
            {
                "dsseEnvelope": {
                    "payloadType": "x",
                    "payload": base64.b64encode(b"{bad").decode("ascii"),
                    "signatures": [{"sig": "AA=="}],
                }
            },
            ed_pub,
        )
    bad_dsse = _sign_ed25519_dsse_bundle(ed25519.Ed25519PrivateKey.generate(), att)
    bad_dsse["dsseEnvelope"]["signatures"].insert(0, "ignore-non-dict")
    with pytest.raises(CosignVerificationError):
        verify_cosign_bundle_offline(att, bad_dsse, ed_pub)

    # Header decoder checks
    header_b64 = base64.b64encode(json.dumps(bundle).encode("utf-8")).decode("ascii")
    assert decode_cosign_bundle_header(header_b64)["mediaType"] == bundle["mediaType"]
    with pytest.raises(CosignVerificationError):
        decode_cosign_bundle_header("")
    with pytest.raises(CosignVerificationError):
        decode_cosign_bundle_header("!!!not-base64!!!")
    with pytest.raises(CosignVerificationError):
        decode_cosign_bundle_header(base64.b64encode(b"[1,2]").decode("ascii"))
    with pytest.raises(CosignVerificationError):
        verify_cosign_bundle_offline(
            att,
            {
                "messageSignature": {
                    "messageDigest": {"algorithm": "SHA2_256", "digest": "!!!"},
                    "signature": "AA==",
                }
            },
            pub_pem,
        )
    with pytest.raises(CosignVerificationError):
        verify_cosign_bundle_offline(
            att,
            {
                "messageSignature": {
                    "messageDigest": {"algorithm": "SHA2_256", "digest": ""},
                    "signature": "AA==",
                }
            },
            pub_pem,
        )


def test_cosign_dsse_ecdsa_curve_dynamic_hash_and_unsupported_curve() -> None:
    att = build_signed_attestation()
    for curve, hash_alg in (
        (ec.SECP256R1(), hashes.SHA256()),
        (ec.SECP384R1(), hashes.SHA384()),
        (ec.SECP521R1(), hashes.SHA512()),
    ):
        priv = ec.generate_private_key(curve)
        pub_pem = (
            priv.public_key()
            .public_bytes(
                serialization.Encoding.PEM,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
            .decode("utf-8")
        )
        dsse_bundle = _sign_ec_dsse_bundle(priv, att, hash_alg)
        res = verify_cosign_bundle_offline(att, dsse_bundle, pub_pem)
        assert res.status == CosignStatus.VERIFIED_COSIGN

    # P-384 signed with wrong hash (SHA256 instead of SHA384) fails closed
    p384_priv = ec.generate_private_key(ec.SECP384R1())
    p384_pub = (
        p384_priv.public_key()
        .public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        .decode("utf-8")
    )
    wrong_hash_bundle = _sign_ec_dsse_bundle(p384_priv, att, hashes.SHA256())
    with pytest.raises(CosignVerificationError, match="DSSE envelope"):
        verify_cosign_bundle_offline(att, wrong_hash_bundle, p384_pub)

    # Unsupported ECDSA curve (SECP256K1) fails closed cleanly
    k1_priv = ec.generate_private_key(ec.SECP256K1())
    k1_pub = (
        k1_priv.public_key()
        .public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        .decode("utf-8")
    )
    k1_bundle = _sign_ec_dsse_bundle(k1_priv, att, hashes.SHA256())
    with pytest.raises(CosignVerificationError, match="Unsupported ECDSA curve"):
        verify_cosign_bundle_offline(att, k1_bundle, k1_pub)


# --- Service-layer tests for Cosign ingestion, key update, SARIF resolved_at, CI mutation ---


async def test_service_cosign_key_update_and_ingestion_flows(
    owner_auth: AuthContext,
    ingestor_auth: AuthContext,
    vault_service: VaultService,
) -> None:
    priv, pub_pem, _ = _generate_ec_keypair()

    # create_repository with valid cosign_public_key_pem
    create_sess = _mock_session_with_repo(None)
    created = await create_repository(
        create_sess,
        owner_auth,
        RepositoryCreate(
            slug="tecno-consultores/demo-cosign",
            display_name="Demo Cosign",
            declared_tier="enterprise",
            cosign_public_key_pem=pub_pem,
        ),
        vault_service,
    )
    assert created.cosign_configured is True

    repo = Repository(
        id=created.repository_id,
        tenant_id=owner_auth.tenant_id,
        slug="tecno-consultores/demo-cosign",
        display_name="Demo Cosign",
        declared_tier="enterprise",
        qa11x_version="3.20.1",
        cosign_public_key_pem=pub_pem,
        fleet_drift_count=0,
        created_at=datetime.now(UTC),
        updated_at=datetime.now(UTC),
    )

    # update_repository_cosign_key happy path + not found
    upd_sess = _mock_session_with_repo(repo)
    upd = await update_repository_cosign_key(
        upd_sess,
        owner_auth,
        CosignKeyCommand(repo_id=repo.id, raw_public_key_pem=pub_pem),
    )
    assert upd.cosign_configured is True
    assert len(upd.public_key_sha256) == 64

    with pytest.raises(ResourceNotFoundError):
        await update_repository_cosign_key(
            _mock_session_with_repo(None),
            owner_auth,
            CosignKeyCommand(repo_id=uuid.uuid4(), raw_public_key_pem=pub_pem),
        )

    # Attestation with valid header Cosign sidecar + tampered rejection
    att = build_signed_attestation()
    att_bytes = json.dumps(att, sort_keys=True, separators=(",", ":")).encode("utf-8")
    att_bundle = _sign_ec_bundle(priv, att_bytes)
    att_hdr = base64.b64encode(json.dumps(att_bundle).encode("utf-8")).decode("ascii")

    ctx = IngestContext(
        auth=ingestor_auth,
        idempotency_key="idem-cosign-att-1",
        vault=vault_service,
        max_sarif_bytes=2_097_152,
        cosign_bundle_header=att_hdr,
    )
    att_out = await ingest_attestation(
        _mock_session_with_repo(repo),
        ctx,
        AttestationIngestIn(repo_slug=repo.slug, attestation=att),
    )
    assert att_out.cosign_status == "VERIFIED_COSIGN"
    assert att_out.cosign_bundle_sha256 is not None

    bad_ctx = IngestContext(
        auth=ingestor_auth,
        idempotency_key="idem-cosign-att-bad",
        vault=vault_service,
        max_sarif_bytes=2_097_152,
        cosign_bundle_header="bad-header",
    )
    with pytest.raises(CosignVerificationError):
        await ingest_attestation(
            _mock_session_with_repo(repo),
            bad_ctx,
            AttestationIngestIn(repo_slug=repo.slug, attestation=att),
        )

    # Signature stripping (omitting Cosign bundle on key-registered repo) fails closed
    strip_sess = _mock_session_with_repo(repo)
    with pytest.raises(CosignVerificationError, match="Cosign bundle is required"):
        await ingest_attestation(
            strip_sess,
            IngestContext(
                auth=ingestor_auth,
                idempotency_key="idem-cosign-strip-att",
                vault=vault_service,
                max_sarif_bytes=2_097_152,
            ),
            AttestationIngestIn(repo_slug=repo.slug, attestation=att),
        )
    strip_sess.commit.assert_awaited_once()

    # Fleet lock with Cosign sidecar records FleetSnapshot
    fleet_doc: dict[str, Any] = {
        "schema_version": "1.0",
        "certified_at": "2026-12-16T10:00:00Z",
        "manifest_sha256": "sha256:" + ("b" * 64),
        "images": [
            {
                "id": "python-uv-3.15",
                "group": "qa-11x",
                "repo": "sinfallas/base-python-uv",
                "tag": "3.15",
                "digest": "sha256:" + ("a" * 64),
                "platforms": ["linux/amd64", "linux/arm64"],
                "certified": True,
            }
        ],
    }
    fleet_bytes = json.dumps(fleet_doc, sort_keys=True, separators=(",", ":")).encode(
        "utf-8"
    )
    fleet_bundle = _sign_ec_bundle(priv, fleet_bytes)
    fl_sess = _mock_session_with_repo(repo)
    fl_out = await ingest_fleet_lock(
        fl_sess,
        IngestContext(
            auth=ingestor_auth,
            idempotency_key="idem-fleet-cosign",
            vault=vault_service,
            max_sarif_bytes=2_097_152,
        ),
        FleetLockIngestIn(
            repo_slug=repo.slug, fleet_lock=fleet_doc, cosign_bundle=fleet_bundle
        ),
    )
    assert fl_out.cosign_status == "VERIFIED_COSIGN"
    assert fl_out.hmac_verified is False
    assert any(
        isinstance(call.args[0], FleetSnapshot) for call in fl_sess.add.call_args_list
    )

    # Fleet lock with FLEET_SIGNING_KEY verifies .hmac sidecar and fails closed on tamper
    fleet_rendered = (json.dumps(fleet_doc, indent=2) + "\n").encode("utf-8")
    fleet_key = "fake-env-fleet-signing-key-11x"
    fleet_hex = hmac.new(
        fleet_key.encode("utf-8"), fleet_rendered, hashlib.sha256
    ).hexdigest()
    fleet_hmac_hdr = f"hmac-sha256:{fleet_hex}  fleet.lock.json\n"
    fl_hmac_out = await ingest_fleet_lock(
        _mock_session_with_repo(repo),
        IngestContext(
            auth=ingestor_auth,
            idempotency_key="idem-fleet-hmac-ok",
            vault=vault_service,
            max_sarif_bytes=2_097_152,
            fleet_hmac_header=fleet_hmac_hdr,
            fleet_signing_key=fleet_key,
        ),
        FleetLockIngestIn(
            repo_slug=repo.slug, fleet_lock=fleet_doc, cosign_bundle=fleet_bundle
        ),
    )
    assert fl_hmac_out.hmac_verified is True

    fl_bad_sess = _mock_session_with_repo(repo)
    with pytest.raises(FleetLockValidationError, match="verification failed"):
        await ingest_fleet_lock(
            fl_bad_sess,
            IngestContext(
                auth=ingestor_auth,
                idempotency_key="idem-fleet-hmac-bad",
                vault=vault_service,
                max_sarif_bytes=2_097_152,
                fleet_hmac_header=f"hmac-sha256:{'0' * 64}  fleet.lock.json",
                fleet_signing_key=fleet_key,
            ),
            FleetLockIngestIn(
                repo_slug=repo.slug, fleet_lock=fleet_doc, cosign_bundle=fleet_bundle
            ),
        )
    fl_bad_sess.commit.assert_awaited_once()

    # Signature stripping on fleet lock and compliance manifest fails closed
    with pytest.raises(CosignVerificationError, match="Cosign bundle is required"):
        await ingest_fleet_lock(
            _mock_session_with_repo(repo),
            IngestContext(
                auth=ingestor_auth,
                idempotency_key="idem-fleet-strip",
                vault=vault_service,
                max_sarif_bytes=2_097_152,
            ),
            FleetLockIngestIn(repo_slug=repo.slug, fleet_lock=fleet_doc),
        )

    # Compliance manifest with valid & invalid Cosign sidecar
    core_manifest: dict[str, Any] = {
        "schema_version": 1,
        "bundle_version": "1.2.0",
        "generated_at_utc": "2026-12-16T10:00:00Z",
        "repository": repo.slug,
        "commit_sha": "a" * 40,
        "verdict": "APTO PARA MERGE",
        "files": [
            {"path": "bundle-manifest.json", "sha256": "b" * 64, "size_bytes": 120}
        ],
    }
    canon_m = json.dumps(
        core_manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    manifest_doc = {
        **core_manifest,
        "manifest_sha256": hashlib.sha256(canon_m).hexdigest(),
    }
    man_bytes = json.dumps(manifest_doc, sort_keys=True, separators=(",", ":")).encode(
        "utf-8"
    )
    man_bundle = _sign_ec_bundle(priv, man_bytes)
    gov_ctx = GovernanceIngestContext(
        auth=ingestor_auth, idempotency_key="idem-man-cosign", vault=vault_service
    )
    man_out = await ingest_compliance_manifest(
        _mock_session_with_repo(repo),
        gov_ctx,
        ComplianceManifestIngestIn(
            repo_slug=repo.slug, manifest=manifest_doc, cosign_bundle=man_bundle
        ),
    )
    assert man_out.cosign_status == "VERIFIED_COSIGN"

    with pytest.raises(CosignVerificationError):
        await ingest_compliance_manifest(
            _mock_session_with_repo(repo),
            GovernanceIngestContext(
                auth=ingestor_auth,
                idempotency_key="idem-man-bad",
                vault=vault_service,
                cosign_bundle_header="bad-b64",
            ),
            ComplianceManifestIngestIn(repo_slug=repo.slug, manifest=manifest_doc),
        )

    man_strip_sess = _mock_session_with_repo(repo)
    with pytest.raises(CosignVerificationError, match="Cosign bundle is required"):
        await ingest_compliance_manifest(
            man_strip_sess,
            gov_ctx,
            ComplianceManifestIngestIn(repo_slug=repo.slug, manifest=manifest_doc),
        )
    man_strip_sess.commit.assert_awaited_once()

    # CI Gate with mutation_msi_pct + mutation_mode
    ci_out = await ingest_ci_gate(
        _mock_session_with_repo(repo),
        gov_ctx,
        CiGateIngestIn(
            repo_slug=repo.slug,
            ci_gate={
                "schema_version": "1.0.0",
                "provider": "gitlab",
                "tier": "enterprise",
                "lang": "en",
                "verdict": "PASS",
                "exit_code": 0,
                "mutation_msi_pct": 87.25,
                "mutation_mode": "incremental",
            },
        ),
    )
    assert ci_out.mutation_msi_pct == 87.25
    assert ci_out.mutation_mode == "incremental"


async def test_sarif_sync_sets_resolved_at_and_clears_on_reappearance(
    ingestor_auth: AuthContext,
) -> None:
    repo_id = uuid.uuid4()
    t0 = datetime.now(UTC) - timedelta(hours=10)
    existing_open = SarifFinding(
        id=uuid.uuid4(),
        tenant_id=ingestor_auth.tenant_id,
        repository_id=repo_id,
        fingerprint="1" * 64,
        rule_id="SEC-01",
        severity="HIGH",
        artifact_uri="src/a.py",
        start_line=10,
        is_suppressed=False,
        status="OPEN",
        occurrences=1,
        first_seen_at=t0,
        last_seen_at=t0,
        resolved_at=None,
    )
    existing_resolved = SarifFinding(
        id=uuid.uuid4(),
        tenant_id=ingestor_auth.tenant_id,
        repository_id=repo_id,
        fingerprint="2" * 64,
        rule_id="SEC-02",
        severity="HIGH",
        artifact_uri="src/b.py",
        start_line=20,
        is_suppressed=False,
        status="RESOLVED",
        occurrences=1,
        first_seen_at=t0,
        last_seen_at=t0,
        resolved_at=t0 + timedelta(hours=2),
    )
    session = MagicMock()
    res_obj = MagicMock()
    res_obj.scalars.return_value.all.return_value = [existing_open, existing_resolved]
    session.execute = AsyncMock(return_value=res_obj)
    session.add = MagicMock()

    reappeared = SarifFindingMeta(
        fingerprint="2" * 64,
        rule_id="SEC-02",
        severity="HIGH",
        artifact_uri="src/b.py",
        start_line=20,
        is_suppressed=False,
        suppression_justification=None,
    )
    await sync_sarif_findings(session, ingestor_auth, repo_id, (reappeared,))
    assert existing_open.status == "RESOLVED"
    assert existing_open.resolved_at is not None
    assert existing_resolved.status == "OPEN"
    assert existing_resolved.resolved_at is None


# --- REQ-004: Trend analytics service + HTTP routes ---


def _make_trends_session(
    repo_id: uuid.UUID,
    findings: list[SarifFinding],
    attestations: list[Attestation],
    ci_runs: list[CiGateRun],
    snapshots: list[FleetSnapshot],
) -> MagicMock:
    table_map: list[tuple[str, Any]] = [
        ("FROM sarif_findings", findings),
        ("FROM attestations", attestations),
        ("FROM ci_gate_runs", ci_runs),
    ]
    session = MagicMock()

    async def _exec(stmt: Any) -> Any:
        sql = str(stmt)
        res = MagicMock()
        if "FROM repositories" in sql:
            res.scalar_one_or_none.return_value = repo_id
            return res
        matched = next((rows for key, rows in table_map if key in sql), snapshots)
        res.scalars.return_value.all.return_value = matched
        return res

    session.execute = AsyncMock(side_effect=_exec)
    return session


async def test_trends_services_compute_mttr_coverage_msi_and_fleet_drift(
    auditor_auth: AuthContext,
) -> None:
    repo_id = uuid.uuid4()
    now = datetime.now(UTC)
    day1 = now - timedelta(days=2)
    day2 = now - timedelta(days=1)

    findings = [
        SarifFinding(
            id=uuid.uuid4(),
            tenant_id=auditor_auth.tenant_id,
            repository_id=repo_id,
            fingerprint="a" * 64,
            rule_id="SEC-01",
            severity="HIGH",
            artifact_uri="src/a.py",
            start_line=1,
            is_suppressed=False,
            status="RESOLVED",
            occurrences=1,
            first_seen_at=day1 - timedelta(hours=6),
            last_seen_at=day1,
            resolved_at=day1,
        ),
        SarifFinding(
            id=uuid.uuid4(),
            tenant_id=auditor_auth.tenant_id,
            repository_id=repo_id,
            fingerprint="b" * 64,
            rule_id="SEC-02",
            severity="MEDIUM",
            artifact_uri="src/b.py",
            start_line=2,
            is_suppressed=False,
            status="OPEN",
            occurrences=1,
            first_seen_at=day2,
            last_seen_at=day2,
            resolved_at=None,
        ),
        SarifFinding(
            id=uuid.uuid4(),
            tenant_id=auditor_auth.tenant_id,
            repository_id=repo_id,
            fingerprint="c" * 64,
            rule_id="SEC-03",
            severity="LOW",
            artifact_uri="src/c.py",
            start_line=3,
            is_suppressed=True,
            status="SUPPRESSED",
            occurrences=1,
            first_seen_at=day2,
            last_seen_at=day2,
            resolved_at=None,
        ),
        SarifFinding(
            id=uuid.uuid4(),
            tenant_id=auditor_auth.tenant_id,
            repository_id=repo_id,
            fingerprint="d" * 64,
            rule_id="SEC-04",
            severity="HIGH",
            artifact_uri="src/d.py",
            start_line=4,
            is_suppressed=False,
            status="RESOLVED",
            occurrences=1,
            first_seen_at=now - timedelta(days=200),
            last_seen_at=now - timedelta(days=199),
            resolved_at=now - timedelta(days=199),
        ),
    ]
    attestations = [
        Attestation(
            id=uuid.uuid4(),
            tenant_id=auditor_auth.tenant_id,
            repository_id=repo_id,
            schema_version=1,
            signature_status="VERIFIED_HMAC",
            cosign_status="VERIFIED_COSIGN",
            cosign_bundle_sha256="e" * 64,
            generated_at_utc=day1,
            git_head_sha="a" * 40,
            git_tree_sha="b" * 40,
            worktree_clean=True,
            manifest_sha256=None,
            attestation_sha256="c" * 64,
            hmac_sha256="d" * 64,
            verdict="APTO PARA MERGE",
            risk_level="BAJO",
            release_gate_decision="GO",
            release_gate_scope="full",
            diff_coverage_status="PASS",
            line_coverage_pct=Decimal("98.00"),
            branch_coverage_pct=Decimal("96.50"),
            breaker_blocked=False,
            breaker_max_streak=0,
            breaker_total_oscillations=0,
            changed_files_count=1,
            ast_dependents_count=0,
            qa_evidence_stages=["unit"],
            blocking_reasons=[],
            idempotency_key="k1",
            created_at=day1,
        ),
        Attestation(
            id=uuid.uuid4(),
            tenant_id=auditor_auth.tenant_id,
            repository_id=repo_id,
            schema_version=1,
            signature_status="VERIFIED_SHA256_ONLY",
            cosign_status="UNSIGNED",
            cosign_bundle_sha256=None,
            generated_at_utc=day2,
            git_head_sha="a" * 40,
            git_tree_sha="b" * 40,
            worktree_clean=True,
            manifest_sha256=None,
            attestation_sha256="c" * 64,
            hmac_sha256=None,
            verdict="APTO PARA MERGE",
            risk_level="BAJO",
            release_gate_decision="GO",
            release_gate_scope="full",
            diff_coverage_status="PASS",
            line_coverage_pct=None,
            branch_coverage_pct=None,
            breaker_blocked=False,
            breaker_max_streak=0,
            breaker_total_oscillations=0,
            changed_files_count=1,
            ast_dependents_count=0,
            qa_evidence_stages=["unit"],
            blocking_reasons=[],
            idempotency_key="k2",
            created_at=day2,
        ),
    ]
    ci_runs = [
        CiGateRun(
            id=uuid.uuid4(),
            tenant_id=auditor_auth.tenant_id,
            repository_id=repo_id,
            schema_version="1.0.0",
            provider="github",
            tier="enterprise",
            lang="en",
            verdict="PASS",
            exit_code=0,
            skipped_gates=0,
            summary_metadata={},
            mutation_msi_pct=Decimal("86.50"),
            mutation_mode="incremental",
            idempotency_key="c1",
            created_at=day1,
        ),
        CiGateRun(
            id=uuid.uuid4(),
            tenant_id=auditor_auth.tenant_id,
            repository_id=repo_id,
            schema_version="1.0.0",
            provider="github",
            tier="enterprise",
            lang="en",
            verdict="PASS",
            exit_code=0,
            skipped_gates=0,
            summary_metadata={},
            mutation_msi_pct=None,
            mutation_mode=None,
            idempotency_key="c2",
            created_at=day2,
        ),
    ]
    snapshots = [
        FleetSnapshot(
            id=uuid.uuid4(),
            tenant_id=auditor_auth.tenant_id,
            repository_id=repo_id,
            fleet_lock_sha256="f" * 64,
            fleet_version="1.1.0",
            fleet_drift_count=2,
            cosign_status="VERIFIED_COSIGN",
            cosign_bundle_sha256="1" * 64,
            created_at=day1,
        ),
        FleetSnapshot(
            id=uuid.uuid4(),
            tenant_id=auditor_auth.tenant_id,
            repository_id=repo_id,
            fleet_lock_sha256="f" * 64,
            fleet_version="1.1.0",
            fleet_drift_count=0,
            cosign_status="UNSIGNED",
            cosign_bundle_sha256=None,
            created_at=day2,
        ),
    ]

    session = _make_trends_session(repo_id, findings, attestations, ci_runs, snapshots)

    mttr = await get_sarif_mttr_trend(session, auditor_auth, "30d", repo_id)
    assert mttr.mean_resolution_hours == 6.0
    assert mttr.median_resolution_hours == 6.0
    assert mttr.resolved_total == 1
    assert mttr.open_total == 1
    assert len(mttr.points) == 1

    cov = await get_coverage_msi_trend(session, auditor_auth, "90d", repo_id)
    assert len(cov.points) == 2
    assert cov.points[0].mutation_msi_pct == 86.5
    assert cov.points[0].mutation_mode == "incremental"

    drift = await get_fleet_drift_trend(session, auditor_auth, "180d", repo_id)
    assert drift.latest_drift_count == 0
    assert drift.max_drift_count == 2
    assert drift.points[0].cosign_verified_count == 1

    summary = await get_trends_summary(session, auditor_auth, "30d", repo_id)
    assert summary.sarif_mttr_mean_hours == 6.0
    assert summary.latest_line_coverage_pct == 98.0
    assert summary.latest_mutation_msi_pct == 86.5
    assert summary.latest_mutation_mode == "incremental"
    assert summary.verification_counts.verified_cosign == 1
    assert summary.verification_counts.verified_hmac == 1
    assert summary.verification_counts.verified_sha256_only == 1
    assert summary.verification_counts.unsigned_cosign == 1

    # Tenant-wide queries (repo_id=None) also succeed
    org_summary = await get_trends_summary(session, auditor_auth, "30d", None)
    assert org_summary.repo_id is None
    assert (
        await get_sarif_mttr_trend(session, auditor_auth, "30d", None)
    ).resolved_total == 1
    assert (
        len((await get_coverage_msi_trend(session, auditor_auth, "30d", None)).points)
        == 2
    )
    assert (
        await get_fleet_drift_trend(session, auditor_auth, "30d", None)
    ).max_drift_count == 2

    # Missing/cross-tenant repo_id raises ResourceNotFoundError -> 404
    missing_sess = MagicMock()
    miss_res = MagicMock()
    miss_res.scalar_one_or_none.return_value = None
    missing_sess.execute = AsyncMock(return_value=miss_res)
    with pytest.raises(ResourceNotFoundError):
        await get_trends_summary(missing_sess, auditor_auth, "30d", uuid.uuid4())


async def test_trends_and_cosign_http_routes_validation_and_error_handlers() -> None:
    tid = uuid.uuid4()
    settings = Settings(
        APP_ENV="qa_test",
        DATABASE_URL="postgresql+asyncpg://u:p@127.0.0.1:5432/db",
        REDIS_URL="redis://127.0.0.1:6379/0",
        HUB_VAULT_KEY=make_vault_key_b64("z"),
    )
    owner_row = {
        "token_id": uuid.uuid4(),
        "tenant_id": tid,
        "tenant_slug": "tecno-alpha",
        "tenant_name": "Tecno Alpha",
        "tenant_active": True,
        "revoked_at": None,
        "expires_at": None,
        "role": "owner",
        "label": "alpha-owner",
        "actor_name": "owner-user",
    }

    def _factory() -> Any:
        @asynccontextmanager
        async def _cm() -> Any:
            session = MagicMock()

            async def _exec(stmt: Any, params: Any = None) -> Any:
                _ = params
                res = MagicMock()
                if "resolve_api_token" in str(stmt):
                    res.mappings.return_value.first.return_value = owner_row
                    return res
                res.scalar_one_or_none.return_value = None
                res.scalars.return_value.all.return_value = []
                return res

            session.execute = AsyncMock(side_effect=_exec)
            session.commit = AsyncMock()
            session.rollback = AsyncMock()
            yield session

        return _cm()

    app = create_app(
        AppOverrides(
            settings=settings,
            session_factory=_factory,
            cache=InMemoryCache(),
            vault=VaultService.from_settings(settings),
        )
    )
    now = datetime.now(UTC)
    hdr = {"Authorization": "Bearer fake-owner-token-123456"}
    async with app.router.lifespan_context(app):
        async with AsyncClient(
            transport=ASGITransport(app=app), base_url="http://test"
        ) as client:
            # Invalid window -> 422
            bad_win = await client.get("/api/v1/trends/summary?window=7d", headers=hdr)
            assert bad_win.status_code == 422

            with (
                patch(
                    "qa_hub.api.trends.get_trends_summary",
                    new=AsyncMock(
                        return_value=TrendsSummaryOut(
                            window="30d", days=30, generated_at_utc=now
                        )
                    ),
                ),
                patch(
                    "qa_hub.api.trends.get_sarif_mttr_trend",
                    new=AsyncMock(
                        return_value=SarifMttrTrendOut(window="30d", days=30)
                    ),
                ),
                patch(
                    "qa_hub.api.trends.get_coverage_msi_trend",
                    new=AsyncMock(
                        return_value=CoverageMsiTrendOut(window="90d", days=90)
                    ),
                ),
                patch(
                    "qa_hub.api.trends.get_fleet_drift_trend",
                    new=AsyncMock(
                        return_value=FleetDriftTrendOut(window="180d", days=180)
                    ),
                ),
            ):
                assert (
                    await client.get("/api/v1/trends/summary?window=30d", headers=hdr)
                ).status_code == 200
                assert (
                    await client.get(
                        "/api/v1/trends/sarif-mttr?window=30d", headers=hdr
                    )
                ).status_code == 200
                assert (
                    await client.get(
                        "/api/v1/trends/coverage-msi?window=90d", headers=hdr
                    )
                ).status_code == 200
                assert (
                    await client.get(
                        "/api/v1/trends/fleet-drift?window=180d", headers=hdr
                    )
                ).status_code == 200

            # Cosign key endpoint rejects PRIVATE KEY with 422 (SEC-06)
            _priv, _pub, priv_pem = _generate_ec_keypair()
            bad_key = await client.post(
                f"/api/v1/repositories/{uuid.uuid4()}/cosign-key",
                headers={**hdr, "Idempotency-Key": "idem-bad-cosign-key"},
                json={"cosign_public_key_pem": priv_pem},
            )
            assert bad_key.status_code == 422

            # CosignVerificationError handler returns 422 with cosign_status=INVALID_COSIGN
            with patch(
                "qa_hub.api.ingest.ingest_attestation",
                new=AsyncMock(side_effect=CosignVerificationError("bad cosign sig")),
            ):
                rej = await client.post(
                    "/api/v1/ingest/attestation",
                    headers={
                        **hdr,
                        "Idempotency-Key": "idem-cosign-rej",
                        "X-QA11X-Cosign-Bundle": "e30=",
                    },
                    json={
                        "repo_slug": "tecno-consultores/demo",
                        "attestation": build_signed_attestation(),
                    },
                )
                assert rej.status_code == 422
                assert rej.json()["cosign_status"] == "INVALID_COSIGN"

            # Fleet-lock route forwards X-QA11X-Fleet-Hmac header and maps error to 422
            bad_fleet_hmac = f"hmac-sha256:{'0' * 64}  fleet.lock.json"
            with patch(
                "qa_hub.api.ingest.ingest_fleet_lock",
                new=AsyncMock(
                    side_effect=FleetLockValidationError(
                        "fleet.lock.json HMAC sidecar verification failed"
                    )
                ),
            ):
                fl_rej = await client.post(
                    "/api/v1/ingest/fleet-lock",
                    headers={
                        **hdr,
                        "Idempotency-Key": "idem-fleet-hmac-rej",
                        "X-QA11X-Cosign-Bundle": "e30=",
                        "X-QA11X-Fleet-Hmac": bad_fleet_hmac,
                    },
                    json={"repo_slug": "tecno-consultores/demo", "fleet_lock": {}},
                )
                assert fl_rej.status_code == 422
