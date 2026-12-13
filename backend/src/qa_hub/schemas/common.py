# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Common strict DTO base model and health response schema."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict


class StrictSchema(BaseModel):
    """Base schema forbidding unknown fields (DISA STIG APSC-DV-002520)."""

    model_config = ConfigDict(extra="forbid", from_attributes=True)


class HealthResponse(StrictSchema):
    """Runtime liveness and dependency health payload."""

    status: str
    service: str
    version: str
    database: str
    keydb: str
