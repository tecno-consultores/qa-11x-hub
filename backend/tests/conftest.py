# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Shared test fixtures (trimodal helpers, fake KeyDB, attestation builder)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import uuid
from typing import Any

import pytest

from qa_hub.security.rbac import AuthContext, Role
from qa_hub.security.vault import VaultService


class InMemoryCache:
    """Hermetic KeyDB stand-in implementing AsyncCacheClient for unit tests."""

    def __init__(self, healthy: bool = True) -> None:
        self._store: dict[str, str] = {}
        self.healthy = healthy

    async def get(self, name: str) -> str | None:
        return self._store.get(name)

    async def set(
        self,
        name: str,
        value: str,
        ex: int | None = None,
        nx: bool = False,
    ) -> bool:
        _ = ex
        if nx and name in self._store:
            return False
        self._store[name] = value
        return True

    async def delete(self, *names: str) -> int:
        removed = 0
        for name in names:
            if name in self._store:
                del self._store[name]
                removed += 1
        return removed

    async def incr(self, name: str) -> int:
        current = int(self._store.get(name, "0")) + 1
        self._store[name] = str(current)
        return current

    async def expire(self, name: str, time: int) -> bool:
        _ = (name, time)
        return True

    async def ping(self) -> bool:
        if not self.healthy:
            raise ConnectionError("KeyDB unreachable")
        return True


def build_signed_attestation(
    *,
    verdict: str = "APTO PARA MERGE",
    risk_level: str = "BAJO",
    hmac_key: str | None = None,
    manifest_sha256: str | None = "c" * 64,
    line_coverage: float | None = 97.5,
    branch_coverage: float | None = 96.2,
    blocking_reasons: list[str] | None = None,
) -> dict[str, Any]:
    """Produce a real pr_verdict_attestation.json using generate_pr_verdict.py rules."""
    core_payload: dict[str, Any] = {
        "schema_version": 1,
        "generated_at_utc": "2026-12-13T12:00:00Z",
        "git_head_sha": "a" * 40,
        "git_tree_sha": "b" * 40,
        "worktree_clean": True,
        "manifest_sha256": manifest_sha256,
        "verdict": verdict,
        "risk_level": risk_level,
        "changed_files": ["backend/src/qa_hub/main.py"],
        "ast_dependents": ["backend/tests/test_api_unit.unit.py"],
        "qa_evidence_stages": ["lint", "unit", "integration"],
        "release_gate": {
            "decision": "GO" if verdict == "APTO PARA MERGE" else "NO_GO",
            "scope": "full",
        },
        "diff_coverage": {
            "status": "PASS",
            "line_coverage_pct": line_coverage,
            "branch_coverage_pct": branch_coverage,
        },
        "breaker_health": {
            "blocked": False,
            "max_streak": 0,
            "total_oscillations": 0,
        },
        "blocking_reasons": blocking_reasons or [],
    }
    canonical_core = json.dumps(
        core_payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    )
    envelope: dict[str, Any] = {
        **core_payload,
        "attestation_sha256": hashlib.sha256(canonical_core.encode()).hexdigest(),
    }
    if hmac_key is not None:
        envelope["hmac_sha256"] = hmac.new(
            hmac_key.encode(), canonical_core.encode(), hashlib.sha256
        ).hexdigest()
    return envelope


def make_vault_key_b64(seed_char: str = "k") -> str:
    """Create a deterministic 32-byte base64 key strictly for test fixtures."""
    return base64.b64encode((seed_char * 32).encode("ascii")).decode("ascii")


@pytest.fixture
def vault_service() -> VaultService:
    """Return a VaultService configured with v1 active and v0 previous key."""
    return VaultService(
        active_kid="v1",
        keyring_b64={
            "v0": make_vault_key_b64("a"),
            "v1": make_vault_key_b64("b"),
        },
    )


@pytest.fixture
def owner_auth() -> AuthContext:
    """Return owner AuthContext for tenant alpha."""
    return AuthContext(
        token_id=uuid.uuid4(),
        tenant_id=uuid.uuid4(),
        tenant_slug="tecno-alpha",
        tenant_name="Tecno Consultores Alpha",
        role=Role.OWNER,
        actor_name="alpha-owner",
    )


@pytest.fixture
def auditor_auth(owner_auth: AuthContext) -> AuthContext:
    """Return auditor AuthContext for same tenant."""
    return AuthContext(
        token_id=uuid.uuid4(),
        tenant_id=owner_auth.tenant_id,
        tenant_slug=owner_auth.tenant_slug,
        tenant_name=owner_auth.tenant_name,
        role=Role.AUDITOR,
        actor_name="alpha-auditor",
    )


@pytest.fixture
def ingestor_auth(owner_auth: AuthContext) -> AuthContext:
    """Return ingestor AuthContext for same tenant."""
    return AuthContext(
        token_id=uuid.uuid4(),
        tenant_id=owner_auth.tenant_id,
        tenant_slug=owner_auth.tenant_slug,
        tenant_name=owner_auth.tenant_name,
        role=Role.INGESTOR,
        actor_name="alpha-ingestor",
    )
