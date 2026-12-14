# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Parser and digest-drift analyzer for qa-11x-fleet-sync dist/fleet.lock.json (R2)."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

_DIGEST_RE = r"^sha256:[0-9a-f]{64}$"
_DRIFT_STATUSES = frozenset({"DRIFT_STALE", "BROKEN_404", "ARCH_MISMATCH"})


class FleetLockValidationError(ValueError):
    """Raised when fleet.lock.json fails schema validation."""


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
    """Canonical certified fleet lockfile exported by qa-11x-fleet-sync (schema_version 1.0)."""

    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["1.0"]
    manifest_sha256: str = Field(pattern=_DIGEST_RE)
    certified_at: str | None = Field(default=None, max_length=64)
    images: list[CanonicalFleetImageEntry] = Field(min_length=1)


class LegacyFleetImageEntry(BaseModel):
    """Deprecated v0.1.0 OCI image entry (accepted for 1 minor release)."""

    model_config = ConfigDict(extra="forbid")

    id: str = Field(min_length=1, max_length=120)
    repo: str = Field(min_length=1, max_length=180)
    tag: str = Field(min_length=1, max_length=64)
    digest: str = Field(pattern=_DIGEST_RE)
    status: str = Field(default="OK", max_length=32)


class LegacyFleetLockSchema(BaseModel):
    """Deprecated v0.1.0 fleet lockfile shape (retained for 1 minor release)."""

    model_config = ConfigDict(extra="forbid")

    schema_version: str = Field(min_length=1, max_length=16)
    fleet_version: str = Field(default="1.0.0", min_length=1, max_length=32)
    generated_at_utc: str | None = Field(default=None, max_length=64)
    images: list[LegacyFleetImageEntry] = Field(min_length=1)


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
    deprecated_format: bool = False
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


def _is_legacy_drifted(
    entry: LegacyFleetImageEntry,
    baseline_digests: dict[str, str] | None,
) -> bool:
    return (entry.status.upper() in _DRIFT_STATUSES) or (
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
        deprecated_format=False,
        certified_at=parsed.certified_at,
        manifest_sha256=parsed.manifest_sha256,
    )


def _evaluate_legacy(
    raw_lock: dict[str, Any],
    baseline_digests: dict[str, str] | None,
) -> FleetDriftReport:
    parsed = LegacyFleetLockSchema.model_validate(raw_lock)
    drifted = [
        img.id for img in parsed.images if _is_legacy_drifted(img, baseline_digests)
    ]
    return FleetDriftReport(
        fleet_lock_sha256=_compute_lock_sha256(raw_lock),
        fleet_version=parsed.fleet_version,
        images_count=len(parsed.images),
        drift_count=len(drifted),
        drifted_images=drifted,
        image_digests={img.id: img.digest for img in parsed.images},
        deprecated_format=True,
        certified_at=parsed.generated_at_utc,
        manifest_sha256=None,
    )


def evaluate_fleet_lock(
    raw_lock: dict[str, Any],
    baseline_digests: dict[str, str] | None = None,
) -> FleetDriftReport:
    """Validate canonical v1.0 or deprecated legacy fleet.lock.json and compute drift."""
    try:
        if "manifest_sha256" in raw_lock or "certified_at" in raw_lock:
            return _evaluate_canonical(raw_lock, baseline_digests)
        return _evaluate_legacy(raw_lock, baseline_digests)
    except ValidationError as exc:
        raise FleetLockValidationError(f"Invalid fleet.lock.json: {exc}") from exc
