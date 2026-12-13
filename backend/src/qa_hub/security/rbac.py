# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Service-layer RBAC enforcement and SHA-256 token hashing (OWASP API5:2023)."""

from __future__ import annotations

import hashlib
import uuid
from dataclasses import dataclass
from enum import StrEnum


class Role(StrEnum):
    """Supported RBAC roles for QA-11X Hub API tokens."""

    OWNER = "owner"
    AUDITOR = "auditor"
    INGESTOR = "ingestor"


READ_ROLES: frozenset[Role] = frozenset({Role.OWNER, Role.AUDITOR})
INGEST_ROLES: frozenset[Role] = frozenset({Role.OWNER, Role.INGESTOR})
ADMIN_ROLES: frozenset[Role] = frozenset({Role.OWNER})


@dataclass(frozen=True, slots=True)
class AuthContext:
    """Verified tenant and role identity bound to an authenticated request."""

    token_id: uuid.UUID
    tenant_id: uuid.UUID
    tenant_slug: str
    tenant_name: str
    role: Role
    actor_name: str


class AuthorizationError(PermissionError):
    """Raised when an authenticated actor lacks the required service-layer role."""


def hash_api_token(raw_token: str) -> str:
    """Derive deterministic SHA-256 hex digest for API token storage and lookup."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def token_prefix(raw_token: str) -> str:
    """Return safe non-secret prefix for operator diagnostics."""
    return raw_token[:8] if len(raw_token) >= 8 else raw_token[:4]


def assert_service_role(auth: AuthContext, allowed: frozenset[Role]) -> None:
    """Enforce RBAC directly inside the service layer (anti-Depends bypass)."""
    if auth.role not in allowed:
        raise AuthorizationError(
            f"Role '{auth.role.value}' is not authorized for this operation"
        )
