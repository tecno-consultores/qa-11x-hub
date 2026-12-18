# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Parser, HMAC sidecar verifier, and drift analyzer for fleet.lock.json (v1.0)."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import re
from dataclasses import dataclass
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from qa_hub.security.json_strict import DuplicateJsonKeyError, loads_strict_json

_DIGEST_RE = r"^sha256:[0-9a-f]{64}$"
_HMAC_PREFIX = "hmac-sha256:"
_HMAC_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_SAFE_SIDECAR_NAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")


class FleetLockValidationError(ValueError):
    """Raised when fleet.lock.json fails schema or HMAC sidecar validation."""


class CanonicalFleetImageEntry(BaseModel):
    """Canonical pinned OCI image entry emitted by qa-11x-fleet-sync (v1.0)."""

    model_config = ConfigDict(extra="forbid")

    id: str = Field(min_length=1, max_length=120)
    group: str = Field(min_length=1, max_length=64)
    repo: str = Field(min_length=1, max_length=180)
    tag: str = Field(min_length=1, max_length=64)
    digest: str = Field(pattern=_DIGEST_RE)
    platforms: list[str] = Field(min_length=1)
    certified: bool
    source_dir: str | None = Field(default=None, max_length=240)


class CanonicalFleetLockSchema(BaseModel):
    """Canonical certified fleet lockfile exported by qa-11x-fleet-sync (v1.0)."""

    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["1.0"]
    manifest_sha256: str = Field(pattern=_DIGEST_RE)
    certified_at: str | None = Field(default=None, max_length=64)
    images: list[CanonicalFleetImageEntry] = Field(min_length=1)


FleetLockSchema = CanonicalFleetLockSchema


@dataclass(frozen=True, slots=True)
class FleetDriftReport:
    """Calculated digest and drift metrics for a repository's fleet lockfile."""

    fleet_lock_sha256: str
    fleet_version: str
    images_count: int
    drift_count: int
    drifted_images: list[str]
    image_digests: dict[str, str]
    certified_at: str | None = None
    manifest_sha256: str | None = None


def _compute_lock_sha256(raw_lock: dict[str, Any]) -> str:
    canonical = json.dumps(
        raw_lock, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _matches_baseline(
    image_id: str,
    digest: str,
    baseline_digests: dict[str, str] | None,
) -> bool:
    if baseline_digests and image_id in baseline_digests:
        return baseline_digests[image_id] == digest
    return True


def _is_canonical_drifted(
    entry: CanonicalFleetImageEntry,
    baseline_digests: dict[str, str] | None,
) -> bool:
    return (not entry.certified) or (
        not _matches_baseline(entry.id, entry.digest, baseline_digests)
    )


def _evaluate_canonical(
    raw_lock: dict[str, Any],
    baseline_digests: dict[str, str] | None,
) -> FleetDriftReport:
    parsed = CanonicalFleetLockSchema.model_validate(raw_lock)
    drifted = [
        img.id for img in parsed.images if _is_canonical_drifted(img, baseline_digests)
    ]
    return FleetDriftReport(
        fleet_lock_sha256=_compute_lock_sha256(raw_lock),
        fleet_version=parsed.schema_version,
        images_count=len(parsed.images),
        drift_count=len(drifted),
        drifted_images=drifted,
        image_digests={img.id: img.digest for img in parsed.images},
        certified_at=parsed.certified_at,
        manifest_sha256=parsed.manifest_sha256,
    )


def evaluate_fleet_lock(
    raw_lock: dict[str, Any],
    baseline_digests: dict[str, str] | None = None,
) -> FleetDriftReport:
    """Validate canonical v1.0 fleet.lock.json and compute drift (fail-closed)."""
    try:
        return _evaluate_canonical(raw_lock, baseline_digests)
    except ValidationError as exc:
        raise FleetLockValidationError(f"Invalid fleet.lock.json: {exc}") from exc


def _validate_sidecar_filename(name: str) -> None:
    if ".." in name or not _SAFE_SIDECAR_NAME_RE.fullmatch(name):
        raise FleetLockValidationError(
            "Invalid filename in fleet.lock.json HMAC sidecar"
        )


def _extract_hmac_hex(token: str) -> str:
    hex_part = token.removeprefix(_HMAC_PREFIX)
    if not _HMAC_HEX_RE.fullmatch(hex_part):
        raise FleetLockValidationError(
            "Invalid fleet.lock.json HMAC sidecar digest format"
        )
    return hex_part


def parse_fleet_hmac_sidecar(raw_hmac: str) -> str:
    """Parse qa-11x-fleet-sync .hmac sidecar or hmac-sha256:<hex64> tag."""
    parts = raw_hmac.strip().split()
    if len(parts) not in (1, 2):
        raise FleetLockValidationError("Invalid fleet.lock.json HMAC sidecar format")
    if len(parts) == 2:
        _validate_sidecar_filename(parts[1])
    return _extract_hmac_hex(parts[0])


def _resolve_raw_fleet_bytes(
    raw_lock: dict[str, Any],
    raw_payload_b64: str | None,
) -> bytes | None:
    if not raw_payload_b64:
        return None
    try:
        raw_bytes = base64.b64decode(raw_payload_b64, validate=True)
        parsed = loads_strict_json(raw_bytes.decode("utf-8"))
    except (
        binascii.Error,
        UnicodeDecodeError,
        DuplicateJsonKeyError,
        ValueError,
    ) as exc:
        raise FleetLockValidationError(
            f"Invalid fleet.lock.json raw payload base64: {exc}"
        ) from exc
    if parsed != raw_lock:
        raise FleetLockValidationError(
            "Raw fleet.lock.json payload does not match submitted JSON"
        )
    return raw_bytes


def _candidate_fleet_bytes(
    raw_lock: dict[str, Any],
    raw_bytes: bytes | None,
) -> list[bytes]:
    if raw_bytes is not None:
        return [raw_bytes]
    pretty_ordered = json.dumps(raw_lock, indent=2, ensure_ascii=False).encode("utf-8")
    pretty_sorted = json.dumps(
        raw_lock, indent=2, sort_keys=True, ensure_ascii=False
    ).encode("utf-8")
    compact_sorted = json.dumps(
        raw_lock, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    return [
        pretty_ordered + b"\n",
        pretty_ordered,
        pretty_sorted + b"\n",
        pretty_sorted,
        compact_sorted,
        compact_sorted + b"\n",
    ]


def _hmac_matches_any(
    candidates: list[bytes],
    signing_key: bytes,
    expected_hex: str,
) -> bool:
    for candidate in candidates:
        computed = hmac.new(signing_key, candidate, hashlib.sha256).hexdigest()
        if hmac.compare_digest(computed, expected_hex):
            return True
    return False


def verify_fleet_lock_hmac(
    raw_lock: dict[str, Any],
    provided_hmac: str | None,
    signing_key: bytes | bytearray | None,
    *,
    raw_payload_b64: str | None = None,
) -> bool:
    """Verify optional qa-11x-fleet-sync .hmac sidecar fail-closed.

    Returns True when verified with a key, False when neither sidecar nor key exists.
    """
    if provided_hmac is None:
        if signing_key is not None:
            raise FleetLockValidationError(
                "fleet.lock.json missing required HMAC sidecar (X-QA11X-Fleet-Hmac)"
            )
        return False
    if signing_key is None:
        raise FleetLockValidationError(
            "Repository has no configured HMAC key to verify fleet.lock.json HMAC sidecar"
        )
    expected_hex = parse_fleet_hmac_sidecar(provided_hmac)
    raw_bytes = _resolve_raw_fleet_bytes(raw_lock, raw_payload_b64)
    candidates = _candidate_fleet_bytes(raw_lock, raw_bytes)
    if not _hmac_matches_any(candidates, bytes(signing_key), expected_hex):
        raise FleetLockValidationError(
            "fleet.lock.json HMAC sidecar verification failed"
        )
    return True
