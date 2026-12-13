# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Parser and digest-drift analyzer for qa-11x-fleet-sync fleet.lock.json."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError

_DIGEST_RE = r"^sha256:[0-9a-f]{64}$"
_DRIFT_STATUSES = frozenset({"DRIFT_STALE", "BROKEN_404", "ARCH_MISMATCH"})


class FleetLockValidationError(ValueError):
    """Raised when fleet.lock.json fails schema validation."""


class FleetImageEntry(BaseModel):
    """Single pinned OCI image entry in fleet.lock.json."""

    model_config = ConfigDict(extra="forbid")

    id: str = Field(min_length=1, max_length=120)
    repo: str = Field(min_length=1, max_length=180)
    tag: str = Field(min_length=1, max_length=64)
    digest: str = Field(pattern=_DIGEST_RE)
    status: str = Field(default="OK", max_length=32)


class FleetLockSchema(BaseModel):
    """Certified fleet lockfile exported by qa-11x-fleet-sync."""

    model_config = ConfigDict(extra="forbid")

    schema_version: str = Field(min_length=1, max_length=16)
    fleet_version: str = Field(default="1.0.0", min_length=1, max_length=32)
    generated_at_utc: str | None = Field(default=None, max_length=64)
    images: list[FleetImageEntry] = Field(min_length=1)


@dataclass(frozen=True, slots=True)
class FleetDriftReport:
    """Calculated digest and drift metrics for a repository's fleet lockfile."""

    fleet_lock_sha256: str
    fleet_version: str
    images_count: int
    drift_count: int
    drifted_images: list[str]
    image_digests: dict[str, str]


def _compute_lock_sha256(raw_lock: dict[str, Any]) -> str:
    canonical = json.dumps(
        raw_lock, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _is_image_drifted(
    entry: FleetImageEntry,
    baseline_digests: dict[str, str] | None,
) -> bool:
    if entry.status.upper() in _DRIFT_STATUSES:
        return True
    if baseline_digests and entry.id in baseline_digests:
        return baseline_digests[entry.id] != entry.digest
    return False


def evaluate_fleet_lock(
    raw_lock: dict[str, Any],
    baseline_digests: dict[str, str] | None = None,
) -> FleetDriftReport:
    """Validate fleet.lock.json and compute digest drift against certified baseline."""
    try:
        parsed = FleetLockSchema.model_validate(raw_lock)
    except ValidationError as exc:
        raise FleetLockValidationError(f"Invalid fleet.lock.json: {exc}") from exc

    drifted = [
        img.id for img in parsed.images if _is_image_drifted(img, baseline_digests)
    ]
    image_digests = {img.id: img.digest for img in parsed.images}
    return FleetDriftReport(
        fleet_lock_sha256=_compute_lock_sha256(raw_lock),
        fleet_version=parsed.fleet_version,
        images_count=len(parsed.images),
        drift_count=len(drifted),
        drifted_images=drifted,
        image_digests=image_digests,
    )
