# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Hermetic FastAPI HTTP unit tests (OSHP headers, prod 422 sanitization, RBAC, routers)."""

from __future__ import annotations

import uuid
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

from conftest import InMemoryCache, build_signed_attestation, make_vault_key_b64
from httpx import ASGITransport, AsyncClient

from qa_hub.config import Settings
from qa_hub.domain.attestation import SignatureStatus
from qa_hub.main import AppOverrides, create_app
from qa_hub.schemas.dashboard import (
    AuditLogEntryOut,
    ChainVerifyOut,
    DashboardSummaryOut,
    TierDistribution,
)
from qa_hub.schemas.ingest import (
    AttestationIngestOut,
    FleetLockIngestOut,
    SarifIngestOut,
)
from qa_hub.schemas.repository import (
    HmacKeyRotateOut,
    RepositoryDetailOut,
    RepositorySummaryOut,
)
from qa_hub.security.rbac import AuthContext, Role
from qa_hub.security.vault import VaultService
from qa_hub.services.ingest_service import AttestationRejectedError
from qa_hub.services.repo_service import DuplicateResourceError, ResourceNotFoundError


def _dispatch_fake_sql(
    sql: str, db_healthy: bool, auth_row: dict[str, Any] | None
) -> Any:
    if "SELECT 1" in sql:
        if not db_healthy:
            raise ConnectionError("PG down")
        return MagicMock()
    res = MagicMock()
    if "resolve_api_token" in sql:
        res.mappings.return_value.first.return_value = auth_row
        return res
    res.scalar_one_or_none.return_value = None
    res.scalars.return_value.all.return_value = []
    res.mappings.return_value.all.return_value = []
    res.mappings.return_value.first.return_value = None
    return res


def _fake_session_factory(
    db_healthy: bool = True, auth_row: dict[str, Any] | None = None
) -> Any:
    @asynccontextmanager
    async def _factory() -> Any:
        sess = MagicMock()
        sess.sync_session = MagicMock()
        sess.sync_session.info = {}
        sess.add = MagicMock()
        sess.flush = AsyncMock()
        sess.commit = AsyncMock()
        sess.rollback = AsyncMock()
        sess.execute = AsyncMock(
            side_effect=lambda stmt, _params=None: _dispatch_fake_sql(
                str(stmt), db_healthy, auth_row
            )
        )
        yield sess

    return _factory


def _auth_row_for(role: str, tenant_id: uuid.UUID) -> dict[str, Any]:
    return {
        "token_id": uuid.uuid4(),
        "tenant_id": tenant_id,
        "tenant_slug": "tecno-alpha",
        "tenant_name": "Tecno Alpha",
        "tenant_active": True,
        "role": role,
        "label": f"alpha-{role}",
        "revoked_at": None,
        "expires_at": None,
    }


def _build_test_app(
    *,
    app_env: str = "development",
    db_healthy: bool = True,
    cache_healthy: bool = True,
    auth_row: dict[str, Any] | None = None,
) -> Any:
    db_url = (
        "postgresql+asyncpg://app_runtime_user:strong_prod_test_cred@postgres:5432/qa_hub_db"
        if app_env == "production"
        else "postgresql+asyncpg://app_runtime_user:app_password@postgres:5432/qa_hub_db"
    )
    settings = Settings(
        APP_ENV=app_env,
        DATABASE_URL=db_url,
        MIGRATION_DATABASE_URL="",
        POSTGRES_PASSWORD="",
        HUB_VAULT_KEY=make_vault_key_b64("v"),
        HUB_LATEST_QA11X_VERSION="3.20.1",
    )
    vault = VaultService.from_settings(settings)
    cache = InMemoryCache(healthy=cache_healthy)
    return create_app(
        AppOverrides(
            settings=settings,
            session_factory=_fake_session_factory(db_healthy, auth_row),
            cache=cache,
            vault=vault,
        )
    )


async def test_health_oshp_headers_and_degraded_state() -> None:
    app = _build_test_app()
    async with app.router.lifespan_context(app):
        async with AsyncClient(
            transport=ASGITransport(app=app), base_url="http://test"
        ) as client:
            resp = await client.get("/health")
            assert resp.status_code == 200
            assert resp.json()["status"] == "healthy"
            assert resp.headers["X-Content-Type-Options"] == "nosniff"
            assert resp.headers["X-Frame-Options"] == "DENY"
            assert "Strict-Transport-Security" in resp.headers
            assert "Content-Security-Policy" in resp.headers

            metrics = await client.get("/metrics")
            assert metrics.status_code == 401

    degraded_app = _build_test_app(db_healthy=False, cache_healthy=False)
    async with degraded_app.router.lifespan_context(degraded_app):
        async with AsyncClient(
            transport=ASGITransport(app=degraded_app), base_url="http://test"
        ) as client:
            resp = await client.get("/health")
            assert resp.status_code == 503
            body = resp.json()
            assert body["database"] == "error"
            assert body["keydb"] == "error"


async def test_production_surface_and_422_sanitization() -> None:
    tid = uuid.uuid4()
    prod_app = _build_test_app(
        app_env="production", auth_row=_auth_row_for("owner", tid)
    )
    assert prod_app.docs_url is None
    assert prod_app.openapi_url is None
    async with prod_app.router.lifespan_context(prod_app):
        async with AsyncClient(
            transport=ASGITransport(app=prod_app), base_url="http://test"
        ) as client:
            resp = await client.post(
                "/api/v1/repositories",
                headers={
                    "Authorization": "Bearer fake-prod-owner-token-1234",
                    "Idempotency-Key": "idem-prod-0001",
                },
                json={"unexpected_field": True},
            )
            assert resp.status_code == 422
            assert resp.json() == {"detail": "Invalid request payload"}


async def test_auth_errors_and_all_routes_dispatch() -> None:
    tid = uuid.uuid4()
    repo_id = uuid.uuid4()
    app = _build_test_app(auth_row=_auth_row_for("owner", tid))
    headers = {
        "Authorization": "Bearer fake-owner-token-12345678",
        "Idempotency-Key": "idem-http-00000001",
    }
    sample_repo = RepositorySummaryOut(
        repository_id=repo_id,
        slug="tecno-consultores/qa-11x-hub",
        display_name="QA-11X Hub",
        declared_tier="enterprise",
        qa11x_version="3.20.0",
        version_drift=False,
        hmac_configured=True,
        fleet_lock_sha256=None,
        fleet_version=None,
        fleet_drift_count=0,
        latest_verdict="APTO PARA MERGE",
        latest_risk_level="BAJO",
        latest_signature_status="VERIFIED_HMAC",
        latest_line_coverage_pct=98.0,
        latest_branch_coverage_pct=96.0,
        latest_attestation_at=datetime.now(UTC),
        latest_git_head_sha="a" * 40,
        latest_sarif_critical=0,
        latest_sarif_high=0,
        latest_sarif_medium=0,
        latest_sarif_low=0,
        latest_suppression_count=0,
    )

    async with app.router.lifespan_context(app):
        async with AsyncClient(
            transport=ASGITransport(app=app), base_url="http://test"
        ) as client:
            # Missing / malformed auth -> 401
            assert (await client.get("/api/v1/repositories")).status_code == 401
            assert (
                await client.get(
                    "/api/v1/repositories", headers={"Authorization": "Basic abc"}
                )
            ).status_code == 401

            # Missing Idempotency-Key -> 400
            r_no_idem = await client.post(
                "/api/v1/repositories",
                headers={"Authorization": headers["Authorization"]},
                json={"slug": "org/repo", "display_name": "Repo"},
            )
            assert r_no_idem.status_code == 400

            # POST /repositories + idempotent replay + conflict
            with patch(
                "qa_hub.api.repositories.create_repository",
                new=AsyncMock(return_value=sample_repo),
            ):
                r1 = await client.post(
                    "/api/v1/repositories",
                    headers=headers,
                    json={
                        "slug": "tecno-consultores/qa-11x-hub",
                        "display_name": "Hub",
                    },
                )
                assert r1.status_code == 201
                r2 = await client.post(
                    "/api/v1/repositories",
                    headers=headers,
                    json={
                        "slug": "tecno-consultores/qa-11x-hub",
                        "display_name": "Hub",
                    },
                )
                assert r2.status_code == 200
                assert r2.headers["X-Idempotency-Replayed"] == "true"
                r_conflict = await client.post(
                    "/api/v1/repositories",
                    headers=headers,
                    json={"slug": "tecno-consultores/other", "display_name": "Other"},
                )
                assert r_conflict.status_code == 409

            # GET /repositories + GET /repositories/{id} + POST /hmac-key
            with patch(
                "qa_hub.api.repositories.list_repositories",
                new=AsyncMock(return_value=[sample_repo]),
            ):
                assert (
                    await client.get("/api/v1/repositories", headers=headers)
                ).status_code == 200

            with patch(
                "qa_hub.api.repositories.get_repository_detail",
                new=AsyncMock(
                    return_value=RepositoryDetailOut(
                        repository=sample_repo, attestations=[], sarif_reports=[]
                    )
                ),
            ):
                assert (
                    await client.get(f"/api/v1/repositories/{repo_id}", headers=headers)
                ).status_code == 200

            with patch(
                "qa_hub.api.repositories.rotate_repository_hmac_key",
                new=AsyncMock(
                    return_value=HmacKeyRotateOut(
                        repository_id=repo_id,
                        slug=sample_repo.slug,
                        hmac_configured=True,
                        key_id="v1",
                        rotated_at_utc=datetime.now(UTC),
                    )
                ),
            ):
                r_rot = await client.post(
                    f"/api/v1/repositories/{repo_id}/hmac-key",
                    headers={**headers, "Idempotency-Key": "idem-rot-000001"},
                    json={"hmac_key": "fake-new-hmac-key-0000001"},
                )
                assert r_rot.status_code == 200

            # Ingest endpoints + domain errors (404, 409, 422)
            with patch(
                "qa_hub.api.ingest.ingest_attestation",
                new=AsyncMock(
                    return_value=AttestationIngestOut(
                        id=uuid.uuid4(),
                        repository_id=repo_id,
                        repo_slug=sample_repo.slug,
                        signature_status="VERIFIED_HMAC",
                        verdict="APTO PARA MERGE",
                        risk_level="BAJO",
                        line_coverage_pct=98.0,
                        branch_coverage_pct=96.0,
                        git_head_sha="a" * 40,
                        ingested_at_utc=datetime.now(UTC),
                    )
                ),
            ):
                r_att = await client.post(
                    "/api/v1/ingest/attestation",
                    headers={**headers, "Idempotency-Key": "idem-att-000001"},
                    json={
                        "repo_slug": sample_repo.slug,
                        "attestation": build_signed_attestation(),
                    },
                )
                assert r_att.status_code == 201

            with patch(
                "qa_hub.api.ingest.ingest_attestation",
                new=AsyncMock(
                    side_effect=AttestationRejectedError(
                        SignatureStatus.SIGNATURE_MISMATCH, "tampered"
                    )
                ),
            ):
                r_bad = await client.post(
                    "/api/v1/ingest/attestation",
                    headers={**headers, "Idempotency-Key": "idem-att-000002"},
                    json={"repo_slug": sample_repo.slug, "attestation": {}},
                )
                assert r_bad.status_code == 422
                assert r_bad.json()["signature_status"] == "SIGNATURE_MISMATCH"

            with patch(
                "qa_hub.api.ingest.ingest_sarif",
                new=AsyncMock(
                    return_value=SarifIngestOut(
                        id=uuid.uuid4(),
                        repository_id=repo_id,
                        repo_slug=sample_repo.slug,
                        tool_name="qa-11x",
                        critical_count=0,
                        high_count=0,
                        medium_count=0,
                        low_count=0,
                        suppression_count=0,
                        ingested_at_utc=datetime.now(UTC),
                    )
                ),
            ):
                r_sarif = await client.post(
                    "/api/v1/ingest/sarif",
                    headers={**headers, "Idempotency-Key": "idem-sarif-0001"},
                    json={
                        "repo_slug": sample_repo.slug,
                        "sarif": {"version": "2.1.0", "runs": []},
                    },
                )
                assert r_sarif.status_code == 201

            with patch(
                "qa_hub.api.ingest.ingest_fleet_lock",
                new=AsyncMock(
                    return_value=FleetLockIngestOut(
                        repository_id=repo_id,
                        repo_slug=sample_repo.slug,
                        fleet_lock_sha256="a" * 64,
                        fleet_version="3.20.0",
                        images_count=1,
                        drift_count=0,
                        drifted_images=[],
                    )
                ),
            ):
                r_fleet = await client.post(
                    "/api/v1/ingest/fleet-lock",
                    headers={**headers, "Idempotency-Key": "idem-fleet-0001"},
                    json={"repo_slug": sample_repo.slug, "fleet_lock": {}},
                )
                assert r_fleet.status_code == 201

            # Dashboard, Exports (JSON + CSV), Audit Log, Verify Chain
            summary_out = DashboardSummaryOut(
                tenant_slug="tecno-alpha",
                tenant_name="Tecno Alpha",
                viewer_role="owner",
                latest_qa11x_version="3.20.0",
                total_repositories=1,
                merge_ready_count=1,
                merge_ready_pct=100.0,
                tier_distribution=TierDistribution(starter=0, standard=0, enterprise=1),
                sarif_critical_total=0,
                sarif_high_total=0,
                sarif_medium_total=0,
                active_suppressions_total=0,
                version_drift_count=0,
                fleet_drift_count=0,
                verified_hmac_count=1,
            )
            with patch(
                "qa_hub.api.dashboard.build_dashboard_summary",
                new=AsyncMock(return_value=summary_out),
            ):
                assert (
                    await client.get("/api/v1/dashboard/summary", headers=headers)
                ).status_code == 200

            with patch(
                "qa_hub.api.dashboard.build_compliance_json",
                new=AsyncMock(return_value={"summary": {}}),
            ):
                r_exp_json = await client.get(
                    "/api/v1/exports/compliance?format=json", headers=headers
                )
                assert r_exp_json.status_code == 200

            with patch(
                "qa_hub.api.dashboard.build_compliance_csv",
                new=AsyncMock(return_value="slug,display_name\norg/a,Repo A\n"),
            ):
                r_exp_csv = await client.get(
                    "/api/v1/exports/compliance?format=csv", headers=headers
                )
                assert r_exp_csv.status_code == 200
                assert "text/csv" in r_exp_csv.headers["content-type"]

            with patch(
                "qa_hub.api.audit.list_audit_entries",
                new=AsyncMock(
                    return_value=[
                        AuditLogEntryOut(
                            id=uuid.uuid4(),
                            seq_num=1,
                            actor_name="alpha-owner",
                            actor_role="owner",
                            resource_name=sample_repo.slug,
                            action="repository.create",
                            outcome="ALLOWED",
                            details={},
                            prev_hash="0" * 64,
                            entry_hash="1" * 64,
                            created_at=datetime.now(UTC),
                        )
                    ]
                ),
            ):
                assert (
                    await client.get("/api/v1/audit-log", headers=headers)
                ).status_code == 200

            with patch(
                "qa_hub.api.audit.verify_audit_chain",
                new=AsyncMock(
                    return_value=ChainVerifyOut(
                        valid=True,
                        checked_entries=1,
                        latest_seq_num=1,
                        latest_hash="1" * 64,
                        broken_seq_num=None,
                        reason=None,
                    )
                ),
            ):
                assert (
                    await client.get("/api/v1/audit-log/verify-chain", headers=headers)
                ).status_code == 200

            # Exception handler coverage (404, 409 dup, 422 ValueError)
            with patch(
                "qa_hub.api.repositories.get_repository_detail",
                new=AsyncMock(side_effect=ResourceNotFoundError("not found")),
            ):
                assert (
                    await client.get(f"/api/v1/repositories/{repo_id}", headers=headers)
                ).status_code == 404

            with patch(
                "qa_hub.api.repositories.create_repository",
                new=AsyncMock(side_effect=DuplicateResourceError("dup")),
            ):
                assert (
                    await client.post(
                        "/api/v1/repositories",
                        headers={**headers, "Idempotency-Key": "idem-dup-00001"},
                        json={"slug": "org/a", "display_name": "A"},
                    )
                ).status_code == 409

            with patch(
                "qa_hub.api.repositories.create_repository",
                new=AsyncMock(side_effect=ValueError("bad slug")),
            ):
                assert (
                    await client.post(
                        "/api/v1/repositories",
                        headers={**headers, "Idempotency-Key": "idem-val-00001"},
                        json={"slug": "org/a", "display_name": "A"},
                    )
                ).status_code == 422

    # Verify auditor gets 403 on owner route
    aud_app = _build_test_app(auth_row=_auth_row_for("auditor", tid))
    async with aud_app.router.lifespan_context(aud_app):
        async with AsyncClient(
            transport=ASGITransport(app=aud_app), base_url="http://test"
        ) as client:
            r_forb = await client.post(
                "/api/v1/repositories",
                headers={
                    "Authorization": "Bearer fake-auditor-token-12345",
                    "Idempotency-Key": "idem-forb-00001",
                },
                json={"slug": "org/a", "display_name": "A"},
            )
            assert r_forb.status_code == 403
            _ = AuthContext(
                token_id=uuid.uuid4(),
                tenant_id=tid,
                tenant_slug="s",
                tenant_name="n",
                role=Role.AUDITOR,
                actor_name="a",
            )
