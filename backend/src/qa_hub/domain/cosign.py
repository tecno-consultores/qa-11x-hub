# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Pure-Python offline Cosign v2/v3 bundle verification (ECDSA/Ed25519 via cryptography).

Zero subprocesses, zero external network/Rekor calls, strict SEC-06 private-key rejection.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519

from qa_hub.security.json_strict import DuplicateJsonKeyError, loads_strict_json

_MAX_HEADER_BYTES = 65_536
_MAX_PEM_BYTES = 4_096

_HASH_ALGORITHMS: dict[str, tuple[Any, Any]] = {
    "SHA2_256": (hashlib.sha256, hashes.SHA256()),
    "SHA256": (hashlib.sha256, hashes.SHA256()),
    "SHA2_384": (hashlib.sha384, hashes.SHA384()),
    "SHA384": (hashlib.sha384, hashes.SHA384()),
    "SHA2_512": (hashlib.sha512, hashes.SHA512()),
    "SHA512": (hashlib.sha512, hashes.SHA512()),
}

_EC_CURVE_HASHES: dict[str, hashes.HashAlgorithm] = {
    "secp256r1": hashes.SHA256(),
    "secp384r1": hashes.SHA384(),
    "secp521r1": hashes.SHA512(),
}

SupportedPublicKey = ec.EllipticCurvePublicKey | ed25519.Ed25519PublicKey


class CosignStatus(StrEnum):
    """Detached Cosign sidecar verification outcome."""

    VERIFIED_COSIGN = "VERIFIED_COSIGN"
    UNSIGNED = "UNSIGNED"
    INVALID_COSIGN = "INVALID_COSIGN"


class CosignKeyValidationError(ValueError):
    """Raised with HTTP 422 when a submitted Cosign public key PEM is invalid or private."""


class CosignVerificationError(ValueError):
    """Raised with HTTP 422 when detached Cosign verification fails."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.status = CosignStatus.INVALID_COSIGN
        self.reason = reason


@dataclass(frozen=True, slots=True)
class CosignVerificationResult:
    """Verified detached Cosign sidecar outcome."""

    status: CosignStatus
    bundle_sha256: str | None


def validate_cosign_public_key_pem(raw_pem: str) -> str:
    """Validate and normalize a Cosign PEM public key (ECDSA or Ed25519); reject private keys."""
    normalized = raw_pem.strip()
    if not normalized or len(normalized.encode("utf-8")) > _MAX_PEM_BYTES:
        raise CosignKeyValidationError(
            "Cosign public key PEM is empty or exceeds 4 KiB"
        )
    if "PRIVATE KEY" in normalized.upper():
        raise CosignKeyValidationError(
            "SEC-06: private key material is forbidden; register a PEM public key only"
        )
    if "BEGIN PUBLIC KEY" not in normalized:
        raise CosignKeyValidationError("Cosign key must be a PEM-encoded PUBLIC KEY")
    _load_supported_public_key(normalized)
    return normalized + "\n"


def compute_public_key_sha256(normalized_pem: str) -> str:
    """Return deterministic 64-hex SHA-256 fingerprint of a normalized public key PEM."""
    return hashlib.sha256(normalized_pem.encode("utf-8")).hexdigest()


def _load_supported_public_key(pem_text: str) -> SupportedPublicKey:
    try:
        loaded = serialization.load_pem_public_key(pem_text.encode("utf-8"))
    except (TypeError, ValueError) as exc:
        raise CosignKeyValidationError(f"Invalid Cosign public key PEM: {exc}") from exc
    if isinstance(loaded, (ec.EllipticCurvePublicKey, ed25519.Ed25519PublicKey)):
        return loaded
    raise CosignKeyValidationError(
        "Unsupported Cosign public key algorithm; require ECDSA or Ed25519"
    )


def decode_cosign_bundle_header(raw_header: str) -> dict[str, Any]:
    """Decode base64-encoded JSON from X-QA11X-Cosign-Bundle rejecting duplicate keys."""
    stripped = raw_header.strip()
    if not stripped or len(stripped) > _MAX_HEADER_BYTES:
        raise CosignVerificationError(
            "X-QA11X-Cosign-Bundle header is empty or oversized"
        )
    try:
        decoded_bytes = base64.b64decode(stripped, validate=True)
        parsed = loads_strict_json(decoded_bytes.decode("utf-8"))
    except (
        binascii.Error,
        UnicodeDecodeError,
        DuplicateJsonKeyError,
        ValueError,
    ) as exc:
        raise CosignVerificationError(
            f"Malformed X-QA11X-Cosign-Bundle: {exc}"
        ) from exc
    if not isinstance(parsed, dict):
        raise CosignVerificationError("Cosign bundle must be a JSON object")
    return parsed


def _canonical_bundle_sha256(bundle_doc: dict[str, Any]) -> str:
    canonical = json.dumps(
        bundle_doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def _decode_b64_strict(raw_value: Any, label: str) -> bytes:
    if not isinstance(raw_value, str) or not raw_value.strip():
        raise CosignVerificationError(
            f"Missing base64 field '{label}' in Cosign bundle"
        )
    try:
        return base64.b64decode(raw_value, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise CosignVerificationError(f"Invalid base64 in '{label}': {exc}") from exc


def _resolve_verified_raw_payload(
    artifact_doc: dict[str, Any], raw_payload_b64: str | None
) -> bytes | None:
    if not raw_payload_b64:
        return None
    raw_bytes = _decode_b64_strict(raw_payload_b64, "cosign_payload_b64")
    try:
        parsed = loads_strict_json(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, DuplicateJsonKeyError, ValueError) as exc:
        raise CosignVerificationError(
            f"Invalid cosign_payload_b64 JSON: {exc}"
        ) from exc
    if parsed != artifact_doc:
        raise CosignVerificationError(
            "cosign_payload_b64 does not match submitted artifact JSON"
        )
    return raw_bytes


def _candidate_artifact_bytes(
    artifact_doc: dict[str, Any], raw_bytes: bytes | None
) -> list[bytes]:
    if raw_bytes is not None:
        return [raw_bytes]
    compact_sorted = json.dumps(
        artifact_doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    pretty_sorted = json.dumps(
        artifact_doc, sort_keys=True, indent=2, ensure_ascii=False
    ).encode("utf-8")
    pretty_ordered = json.dumps(artifact_doc, indent=2, ensure_ascii=False).encode(
        "utf-8"
    )
    return [
        compact_sorted,
        compact_sorted + b"\n",
        pretty_sorted + b"\n",
        pretty_sorted,
        pretty_ordered + b"\n",
        pretty_ordered,
    ]


def _verify_asymmetric_sig(
    public_key: SupportedPublicKey,
    signature: bytes,
    message: bytes,
    hash_alg: Any,
) -> bool:
    try:
        if isinstance(public_key, ed25519.Ed25519PublicKey):
            public_key.verify(signature, message)
        else:
            public_key.verify(signature, message, ec.ECDSA(hash_alg))
    except InvalidSignature:
        return False
    return True


def _extract_message_digest_spec(
    msg_sig: dict[str, Any],
) -> tuple[Any, Any, bytes, bytes]:
    digest_block = msg_sig.get("messageDigest")
    if not isinstance(digest_block, dict):
        raise CosignVerificationError(
            "Cosign bundle missing messageSignature.messageDigest"
        )
    alg_name = str(digest_block.get("algorithm", "")).upper()
    if alg_name not in _HASH_ALGORITHMS:
        raise CosignVerificationError(
            f"Unsupported Cosign digest algorithm '{alg_name}'"
        )
    hasher_fn, crypto_hash = _HASH_ALGORITHMS[alg_name]
    expected_digest = _decode_b64_strict(
        digest_block.get("digest"), "messageDigest.digest"
    )
    sig_bytes = _decode_b64_strict(
        msg_sig.get("signature"), "messageSignature.signature"
    )
    return hasher_fn, crypto_hash, expected_digest, sig_bytes


def _verify_message_signature(
    msg_sig: dict[str, Any],
    candidates: list[bytes],
    public_key: SupportedPublicKey,
) -> None:
    hasher_fn, crypto_hash, expected_digest, sig_bytes = _extract_message_digest_spec(
        msg_sig
    )
    for candidate in candidates:
        if hmac.compare_digest(hasher_fn(candidate).digest(), expected_digest):
            if _verify_asymmetric_sig(public_key, sig_bytes, candidate, crypto_hash):
                return
    raise CosignVerificationError(
        "Cosign messageSignature digest or cryptographic signature mismatch"
    )


def _dsse_pae(payload_type: str, payload: bytes) -> bytes:
    pt_bytes = payload_type.encode("utf-8")
    return (
        b"DSSEv1 "
        + str(len(pt_bytes)).encode("ascii")
        + b" "
        + pt_bytes
        + b" "
        + str(len(payload)).encode("ascii")
        + b" "
        + payload
    )


def _parse_dsse_payload(dsse: dict[str, Any], artifact_doc: dict[str, Any]) -> bytes:
    payload_bytes = _decode_b64_strict(dsse.get("payload"), "dsseEnvelope.payload")
    try:
        parsed_dsse = loads_strict_json(payload_bytes.decode("utf-8"))
    except (UnicodeDecodeError, DuplicateJsonKeyError, ValueError) as exc:
        raise CosignVerificationError(f"Invalid DSSE payload JSON: {exc}") from exc
    if parsed_dsse != artifact_doc:
        raise CosignVerificationError(
            "DSSE envelope payload does not match artifact JSON"
        )
    return payload_bytes


def _resolve_dsse_hash(public_key: SupportedPublicKey) -> hashes.HashAlgorithm:
    if isinstance(public_key, ed25519.Ed25519PublicKey):
        return hashes.SHA256()
    hash_alg = _EC_CURVE_HASHES.get(public_key.curve.name.lower())
    if hash_alg is None:
        raise CosignVerificationError(
            f"Unsupported ECDSA curve '{public_key.curve.name}' for DSSE verification"
        )
    return hash_alg


def _match_dsse_signatures(
    signatures: list[Any],
    pae_bytes: bytes,
    public_key: SupportedPublicKey,
) -> bool:
    hash_alg = _resolve_dsse_hash(public_key)
    for entry in signatures:
        if not isinstance(entry, dict):
            continue
        sig_bytes = _decode_b64_strict(
            entry.get("sig"), "dsseEnvelope.signatures[].sig"
        )
        if _verify_asymmetric_sig(public_key, sig_bytes, pae_bytes, hash_alg):
            return True
    return False


def _verify_dsse_envelope(
    dsse: dict[str, Any],
    artifact_doc: dict[str, Any],
    public_key: SupportedPublicKey,
) -> None:
    payload_type = dsse.get("payloadType")
    signatures = dsse.get("signatures")
    if not isinstance(payload_type, str) or not isinstance(signatures, list):
        raise CosignVerificationError(
            "Invalid DSSE envelope structure in Cosign bundle"
        )
    if not signatures:
        raise CosignVerificationError(
            "Invalid DSSE envelope structure in Cosign bundle"
        )
    payload_bytes = _parse_dsse_payload(dsse, artifact_doc)
    pae_bytes = _dsse_pae(payload_type, payload_bytes)
    if not _match_dsse_signatures(signatures, pae_bytes, public_key):
        raise CosignVerificationError(
            "DSSE envelope cryptographic signature verification failed"
        )


def _dispatch_cosign_envelope(
    bundle_doc: dict[str, Any],
    artifact_doc: dict[str, Any],
    public_key: SupportedPublicKey,
    raw_bytes: bytes | None,
) -> None:
    msg_sig = bundle_doc.get("messageSignature")
    if isinstance(msg_sig, dict):
        candidates = _candidate_artifact_bytes(artifact_doc, raw_bytes)
        _verify_message_signature(msg_sig, candidates, public_key)
        return
    dsse = bundle_doc.get("dsseEnvelope")
    if isinstance(dsse, dict):
        _verify_dsse_envelope(dsse, artifact_doc, public_key)
        return
    raise CosignVerificationError(
        "Cosign bundle must contain messageSignature or dsseEnvelope"
    )


def verify_cosign_bundle_offline(
    artifact_doc: dict[str, Any],
    bundle_doc: dict[str, Any] | None,
    repo_public_key_pem: str | None,
    *,
    raw_payload_b64: str | None = None,
) -> CosignVerificationResult:
    """Verify optional detached Cosign sidecar offline in pure Python (fail-closed)."""
    if bundle_doc is None:
        if repo_public_key_pem:
            raise CosignVerificationError(
                "Cosign bundle is required for repositories with a registered "
                "cosign_public_key_pem"
            )
        return CosignVerificationResult(
            status=CosignStatus.UNSIGNED, bundle_sha256=None
        )
    if not repo_public_key_pem:
        raise CosignVerificationError(
            "Repository has no registered cosign_public_key_pem for Cosign verification"
        )
    public_key = _load_supported_public_key(repo_public_key_pem)
    raw_bytes = _resolve_verified_raw_payload(artifact_doc, raw_payload_b64)
    _dispatch_cosign_envelope(bundle_doc, artifact_doc, public_key, raw_bytes)
    return CosignVerificationResult(
        status=CosignStatus.VERIFIED_COSIGN,
        bundle_sha256=_canonical_bundle_sha256(bundle_doc),
    )
