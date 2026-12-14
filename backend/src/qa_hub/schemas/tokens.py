# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Owner-scoped API token revocation request and response schemas."""

from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import Field

from qa_hub.schemas.common import StrictSchema


class TokenRevokeIn(StrictSchema):
    """Optional revocation justification payload."""

    reason: str | None = Field(default=None, max_length=200)


class TokenRevokeOut(StrictSchema):
    """Confirmation after owner-scoped API token revocation (never returns token secret)."""

    token_id: uuid.UUID
    token_prefix: str
    role: str
    label: str
    revoked: bool
    revoked_at_utc: datetime
