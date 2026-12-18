# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""v1.0.0/v1.2.0 contract freeze tests: WORM checkpoint export, RBAC, and OpenAPI v1 parity (REQ-006)."""

from __future__ import annotations

import json
import os
import uuid
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

from conftest import InMemoryCache, make_vault_key_b64
from httpx import ASGITransport, AsyncClient

from qa_hub import __version__
from qa_hub.config import Settings
from qa_hub.db.models import AuditLogWorm
from qa_hub.main import AppOverrides, create_app
from qa_hub.schemas.dashboard import AuditCheckpointOut
from qa_hub.schemas.repository import RepositoryCreate
from qa_hub.security.rbac import AuthContext, Role
from qa_hub.security.vault import VaultService
from qa_hub.services.audit_service import (
    GENESIS_HASH,
    compute_checkpoint_digest,
    compute_worm_entry_hash,
    export_audit_checkpoint,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
FROZEN_OPENAPI = REPO_ROOT / "docs" / "schemas" / "openapi-v1.json"


def _make_auth(role: Role, tid: uuid.UUID) -> AuthContext:
    return AuthContext(
        token_id=uuid.uuid4(),
        tenant_id=tid,
        tenant_slug="tecno-alpha",
        tenant_name="Tecno Alpha",
        role=role,
        actor_name="auditor-bot",
    )


def _session_with_rows(rows: list[AuditLogWorm]) -> MagicMock:
    result_obj = MagicMock()
    scalars_obj = MagicMock()
    scalars_obj.all.return_value = rows
    result_obj.scalars.return_value = scalars_obj
    session = MagicMock()
    session.execute = AsyncMock(return_value=result_obj)
    return session


async def test_export_audit_checkpoint_virgin_and_nominal() -> None:
    tid = uuid.uuid4()
    auth = _make_auth(Role.AUDITOR, tid)

    # 1. Virgin empty tenant ledger -> GENESIS_HASH, seq_num=0, entry_count=0, valid=True
    virgin = await export_audit_checkpoint(_session_with_rows([]), auth)
    assert virgin.schema_version == "1.0.0"
    assert virgin.tenant_id == tid
    assert virgin.valid is True
    assert virgin.seq_num == 0
    assert virgin.entry_count == 0
    assert virgin.latest_hash == GENESIS_HASH
    expected_virgin_sha = compute_checkpoint_digest(
        {
            "schema_version": "1.0.0",
            "tenant_id": str(tid),
            "valid": True,
            "seq_num": 0,
            "entry_count": 0,
            "latest_hash": GENESIS_HASH,
        }
    )
    assert virgin.checkpoint_sha256 == expected_virgin_sha

    # 2. Nominal chain entry -> independent auditor SHA-256 verification matches
    eid = uuid.uuid4()
    created = datetime(2026, 12, 15, 12, 0, 0, tzinfo=UTC)
    entry_hash = compute_worm_entry_hash(
        {
            "id": str(eid),
            "tenant_id": str(tid),
            "actor_name": "ci-bot",
            "actor_role": "ingestor",
            "resource_name": "tecno-consultores/qa-11x-hub",
            "action": "ingest.attestation",
            "outcome": "ACCEPTED",
            "details": {"verdict": "APTO PARA MERGE"},
            "prev_hash": GENESIS_HASH,
            "created_at": "2026-12-15T12:00:00.000000Z",
        }
    )
    row = AuditLogWorm(
        id=eid,
        seq_num=7,
        tenant_id=tid,
        actor_name="ci-bot",
        actor_role="ingestor",
        resource_name="tecno-consultores/qa-11x-hub",
        action="ingest.attestation",
        outcome="ACCEPTED",
        details={"verdict": "APTO PARA MERGE"},
        prev_hash=GENESIS_HASH,
        entry_hash=entry_hash,
        created_at=created,
    )
    nominal = await export_audit_checkpoint(_session_with_rows([row]), auth)
    assert nominal.valid is True
    assert nominal.seq_num == 7
    assert nominal.entry_count == 1
    assert nominal.latest_hash == entry_hash
    assert nominal.checkpoint_sha256 == compute_checkpoint_digest(
        {
            "schema_version": "1.0.0",
            "tenant_id": str(tid),
            "valid": True,
            "seq_num": 7,
            "entry_count": 1,
            "latest_hash": entry_hash,
        }
    )

    # 3. Tampered WORM row -> checkpoint records valid=False cleanly
    row.entry_hash = "f" * 64
    tampered = await export_audit_checkpoint(_session_with_rows([row]), auth)
    assert tampered.valid is False
    assert tampered.seq_num == 0
    assert tampered.entry_count == 1
    assert tampered.latest_hash == GENESIS_HASH


def _make_session_factory(auth_row: dict[str, Any]) -> Any:
    def _factory() -> Any:
        @asynccontextmanager
        async def _cm() -> Any:
            session = MagicMock()

            async def _exec(stmt: Any, params: Any = None) -> Any:
                res = MagicMock()
                if "resolve_api_token" in str(stmt):
                    res.mappings.return_value.first.return_value = auth_row
                    return res
                res.scalars.return_value.all.return_value = []
                return res

            session.execute = AsyncMock(side_effect=_exec)
            session.commit = AsyncMock()
            session.rollback = AsyncMock()
            yield session

        return _cm()

    return _factory


async def test_audit_checkpoint_http_route_and_rbac() -> None:
    tid = uuid.uuid4()
    settings = Settings(
        APP_ENV="qa_test",
        DATABASE_URL="postgresql+asyncpg://u:p@127.0.0.1:5432/db",
        REDIS_URL="redis://127.0.0.1:6379/0",
        HUB_VAULT_KEY=make_vault_key_b64("c"),
    )
    auditor_row = {
        "token_id": uuid.uuid4(),
        "tenant_id": tid,
        "tenant_slug": "tecno-alpha",
        "tenant_name": "Tecno Alpha",
        "tenant_active": True,
        "revoked_at": None,
        "expires_at": None,
        "role": "auditor",
        "label": "alpha-auditor",
        "actor_name": "auditor-user",
    }
    app = create_app(
        AppOverrides(
            settings=settings,
            session_factory=_make_session_factory(auditor_row),
            cache=InMemoryCache(),
            vault=VaultService.from_settings(settings),
        )
    )
    sample_cp = AuditCheckpointOut(
        schema_version="1.0.0",
        tenant_id=tid,
        valid=True,
        seq_num=3,
        entry_count=3,
        latest_hash="a" * 64,
        checkpoint_sha256="b" * 64,
        generated_at_utc="2026-12-15T12:00:00.000000Z",
    )
    async with app.router.lifespan_context(app):
        async with AsyncClient(
            transport=ASGITransport(app=app), base_url="http://test"
        ) as client:
            with patch(
                "qa_hub.api.audit.export_audit_checkpoint",
                new=AsyncMock(return_value=sample_cp),
            ):
                resp = await client.get(
                    "/api/v1/audit-log/checkpoint",
                    headers={"Authorization": "Bearer fake-auditor-token-123456"},
                )
            assert resp.status_code == 200
            body = resp.json()
            assert body["schema_version"] == "1.0.0"
            assert body["seq_num"] == 3
            assert body["checkpoint_sha256"] == "b" * 64

    # Ingestor role is forbidden (403) from reading WORM checkpoints
    ingestor_app = create_app(
        AppOverrides(
            settings=settings,
            session_factory=_make_session_factory({**auditor_row, "role": "ingestor"}),
            cache=InMemoryCache(),
            vault=VaultService.from_settings(settings),
        )
    )
    async with ingestor_app.router.lifespan_context(ingestor_app):
        async with AsyncClient(
            transport=ASGITransport(app=ingestor_app), base_url="http://test"
        ) as client:
            forb = await client.get(
                "/api/v1/audit-log/checkpoint",
                headers={"Authorization": "Bearer fake-ingestor-token-12345"},
            )
            assert forb.status_code == 403


def test_openapi_v1_frozen_contract_parity() -> None:
    assert FROZEN_OPENAPI.is_file(), "Missing frozen docs/schemas/openapi-v1.json"
    frozen = json.loads(FROZEN_OPENAPI.read_text(encoding="utf-8"))
    assert frozen["x-qa-11x-contract-freeze"]["version"] == "1.2.0"
    assert (
        frozen["x-qa-11x-contract-freeze"]["deprecation_policy"]
        == "1-minor-additive-only"
    )

    live = create_app().openapi()
    assert live["info"]["version"] == "1.2.0"
    assert set(live["paths"].keys()) == set(frozen["paths"].keys())
    assert "/api/v1/audit-log/checkpoint" in live["paths"]
    assert "/api/v1/trends/summary" in live["paths"]
    assert "/api/v1/trends/sarif-mttr" in live["paths"]
    assert "/api/v1/trends/coverage-msi" in live["paths"]
    assert "/api/v1/trends/fleet-drift" in live["paths"]
    assert set(live["components"]["schemas"].keys()) == set(
        frozen["components"]["schemas"].keys()
    )
    assert "AuditCheckpointOut" in live["components"]["schemas"]
    assert "TrendsSummaryOut" in live["components"]["schemas"]


def test_h03_synchronized_version_defaults() -> None:
    """H-03: Hub runtime, schema, and OpenAPI defaults stay on 1.2.0 / 3.23.1."""
    assert __version__ == "1.2.0"
    with patch.dict(os.environ, {}, clear=True):
        assert Settings().hub_latest_qa11x_version == "3.23.1"
    repo_in = RepositoryCreate(slug="tecno-consultores/demo", display_name="Demo")
    assert repo_in.qa11x_version == "3.23.1"

    frozen = json.loads(FROZEN_OPENAPI.read_text(encoding="utf-8"))
    live = create_app().openapi()
    frozen_props = frozen["components"]["schemas"]["RepositoryCreate"]["properties"]
    live_props = live["components"]["schemas"]["RepositoryCreate"]["properties"]
    assert frozen_props["qa11x_version"]["default"] == "3.23.1"
    assert live_props["qa11x_version"]["default"] == "3.23.1"
