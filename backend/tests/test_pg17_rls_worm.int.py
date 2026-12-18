# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Live PostgreSQL 17 RLS (NOBYPASSRLS), WORM trigger, Vault HMAC & KeyDB integration tests."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import uuid
from datetime import UTC, datetime

import pytest
from conftest import build_signed_attestation, make_vault_key_b64
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from httpx import ASGITransport, AsyncClient
from redis.asyncio import Redis
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from qa_hub.config import Settings
from qa_hub.db.session import apply_rls_tenant_context, create_engine_and_sessionmaker
from qa_hub.domain.cosign import compute_public_key_sha256
from qa_hub.main import AppOverrides, create_app
from qa_hub.security.rbac import Role, hash_api_token, token_prefix
from qa_hub.security.vault import VaultService
from qa_hub.services.audit_service import compute_checkpoint_digest

pytestmark = pytest.mark.integration

_RLS_TABLES = (
    "tenants",
    "api_tokens",
    "repositories",
    "attestations",
    "sarif_reports",
    "sarif_findings",
    "compliance_manifests",
    "ci_gate_runs",
    "fleet_snapshots",
    "idempotency_records",
    "audit_log_worm",
)


async def _seed_tenant_with_tokens(
    migration_url: str,
    slug: str,
    name: str,
) -> tuple[uuid.UUID, dict[str, str]]:
    engine, factory = create_engine_and_sessionmaker(migration_url)
    tenant_id = uuid.uuid4()
    tokens = {
        "owner": f"fake-{slug}-owner-{uuid.uuid4().hex}",
        "auditor": f"fake-{slug}-auditor-{uuid.uuid4().hex}",
        "ingestor": f"fake-{slug}-ingestor-{uuid.uuid4().hex}",
    }
    try:
        async with factory() as session:
            await session.execute(
                text("SELECT set_config('app.current_tenant_id', :tid, true)"),
                {"tid": str(tenant_id)},
            )
            await session.execute(
                text(
                    "INSERT INTO tenants (id, slug, name, is_active, created_at) "
                    "VALUES (:id, :slug, :name, true, :created_at)"
                ),
                {
                    "id": str(tenant_id),
                    "slug": slug,
                    "name": name,
                    "created_at": datetime.now(UTC),
                },
            )
            for role_name, raw_tok in tokens.items():
                await session.execute(
                    text(
                        "INSERT INTO api_tokens "
                        "(id, tenant_id, token_hash, token_prefix, role, label, created_at) "
                        "VALUES (:id, :tid, :h, :prefix, :role, :label, :created_at)"
                    ),
                    {
                        "id": str(uuid.uuid4()),
                        "tid": str(tenant_id),
                        "h": hash_api_token(raw_tok),
                        "prefix": token_prefix(raw_tok),
                        "role": Role(role_name).value,
                        "label": f"{slug}-{role_name}",
                        "created_at": datetime.now(UTC),
                    },
                )
            await session.commit()
    finally:
        await engine.dispose()
    return tenant_id, tokens


async def test_pg17_rls_catalog_and_nobypassrls_role() -> None:
    runtime_url = os.environ["DATABASE_URL"]
    engine, factory = create_engine_and_sessionmaker(runtime_url)
    try:
        async with factory() as session:
            role_row = (
                (
                    await session.execute(
                        text(
                            "SELECT rolname, rolsuper, rolbypassrls "
                            "FROM pg_catalog.pg_roles WHERE rolname = current_user"
                        )
                    )
                )
                .mappings()
                .one()
            )
            assert role_row["rolname"] == "app_runtime_user"
            assert role_row["rolsuper"] is False
            assert role_row["rolbypassrls"] is False

            rows = (
                (
                    await session.execute(
                        text(
                            "SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity "
                            "FROM pg_catalog.pg_class c "
                            "JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace "
                            "WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p')"
                        )
                    )
                )
                .mappings()
                .all()
            )
            by_table = {row["relname"]: row for row in rows}
            for tbl in _RLS_TABLES:
                assert by_table[tbl]["relrowsecurity"] is True, tbl
                assert by_table[tbl]["relforcerowsecurity"] is True, tbl

            view_row = (
                (
                    await session.execute(
                        text(
                            "SELECT reloptions FROM pg_catalog.pg_class "
                            "WHERE relname = 'v_tenant_repository_posture'"
                        )
                    )
                )
                .mappings()
                .one()
            )
            assert "security_invoker=true" in (view_row["reloptions"] or [])
    finally:
        await engine.dispose()


async def test_multitenant_rls_worm_hmac_and_idempotency_end_to_end() -> None:
    runtime_url = os.environ["DATABASE_URL"]
    migration_url = os.environ["MIGRATION_DATABASE_URL"]
    redis_url = os.environ["REDIS_URL"]

    tid_a, tok_a = await _seed_tenant_with_tokens(
        migration_url, f"tenant-a-{uuid.uuid4().hex[:6]}", "Tenant Alpha"
    )
    tid_b, tok_b = await _seed_tenant_with_tokens(
        migration_url, f"tenant-b-{uuid.uuid4().hex[:6]}", "Tenant Beta"
    )

    settings = Settings(
        APP_ENV="qa_test",
        DATABASE_URL=runtime_url,
        REDIS_URL=redis_url,
        HUB_VAULT_KEY=make_vault_key_b64("q"),
        HUB_LATEST_QA11X_VERSION="3.20.0",
    )
    runtime_engine, runtime_factory = create_engine_and_sessionmaker(runtime_url)
    redis_client = Redis.from_url(redis_url, decode_responses=True)
    app = create_app(
        AppOverrides(
            settings=settings,
            session_factory=runtime_factory,
            cache=redis_client,
            vault=VaultService.from_settings(settings),
        )
    )

    try:
        async with app.router.lifespan_context(app):
            async with AsyncClient(
                transport=ASGITransport(app=app), base_url="http://hub-test"
            ) as client:
                # 1. Health check verifies live PG17 + KeyDB
                health = await client.get("/health")
                assert health.status_code == 200
                assert health.json()["database"] == "ok"
                assert health.json()["keydb"] == "ok"

                # 2. Tenant B creates a repository with atomic Idempotency-Key
                idem_repo_b = f"idem-repo-b-{uuid.uuid4().hex}"
                r_b1 = await client.post(
                    "/api/v1/repositories",
                    headers={
                        "Authorization": f"Bearer {tok_b['owner']}",
                        "Idempotency-Key": idem_repo_b,
                    },
                    json={
                        "slug": "beta-org/secret-core",
                        "display_name": "Beta Secret Core",
                        "declared_tier": "enterprise",
                        "qa11x_version": "3.20.0",
                    },
                )
                assert r_b1.status_code == 201
                repo_b_id = r_b1.json()["repository_id"]

                # Replay with identical Idempotency-Key -> 200, zero duplicates
                r_b_replay = await client.post(
                    "/api/v1/repositories",
                    headers={
                        "Authorization": f"Bearer {tok_b['owner']}",
                        "Idempotency-Key": idem_repo_b,
                    },
                    json={
                        "slug": "beta-org/secret-core",
                        "display_name": "Beta Secret Core",
                        "declared_tier": "enterprise",
                        "qa11x_version": "3.20.0",
                    },
                )
                assert r_b_replay.status_code == 200
                assert r_b_replay.headers["X-Idempotency-Replayed"] == "true"
                assert r_b_replay.json()["repository_id"] == repo_b_id

                # Same Idempotency-Key with DIFFERENT payload -> 409 Conflict
                r_b_conflict = await client.post(
                    "/api/v1/repositories",
                    headers={
                        "Authorization": f"Bearer {tok_b['owner']}",
                        "Idempotency-Key": idem_repo_b,
                    },
                    json={
                        "slug": "beta-org/other-repo",
                        "display_name": "Conflict Repo",
                        "declared_tier": "standard",
                        "qa11x_version": "3.20.0",
                    },
                )
                assert r_b_conflict.status_code == 409

                # 3. Tenant A creates its own repository and cannot see/mutate Tenant B
                r_a1 = await client.post(
                    "/api/v1/repositories",
                    headers={
                        "Authorization": f"Bearer {tok_a['owner']}",
                        "Idempotency-Key": f"idem-repo-a-{uuid.uuid4().hex}",
                    },
                    json={
                        "slug": "alpha-org/qa-11x-hub",
                        "display_name": "Alpha Hub",
                        "declared_tier": "enterprise",
                        "qa11x_version": "3.20.0",
                    },
                )
                assert r_a1.status_code == 201
                repo_a_id = r_a1.json()["repository_id"]

                # Tenant A HTTP isolation: list returns only Alpha, detail of Beta -> 404
                list_a = await client.get(
                    "/api/v1/repositories",
                    headers={"Authorization": f"Bearer {tok_a['auditor']}"},
                )
                assert list_a.status_code == 200
                assert [r["slug"] for r in list_a.json()] == ["alpha-org/qa-11x-hub"]

                detail_b_as_a = await client.get(
                    f"/api/v1/repositories/{repo_b_id}",
                    headers={"Authorization": f"Bearer {tok_a['owner']}"},
                )
                assert detail_b_as_a.status_code == 404

                # 4. Direct PG17 RLS negative isolation as app_runtime_user (table & security_invoker view)
                async with runtime_factory() as rls_sess:
                    await apply_rls_tenant_context(rls_sess, tid_a)
                    direct_b = (
                        await rls_sess.execute(
                            text("SELECT id FROM repositories WHERE id = :rid"),
                            {"rid": repo_b_id},
                        )
                    ).fetchall()
                    assert direct_b == []

                    view_b = (
                        await rls_sess.execute(
                            text(
                                "SELECT repository_id FROM v_tenant_repository_posture "
                                "WHERE repository_id = :rid"
                            ),
                            {"rid": repo_b_id},
                        )
                    ).fetchall()
                    assert view_b == []

                    upd = await rls_sess.execute(
                        text(
                            "UPDATE repositories SET display_name = 'pwned' WHERE id = :rid"
                        ),
                        {"rid": repo_b_id},
                    )
                    assert upd.rowcount == 0

                    dele = await rls_sess.execute(
                        text("DELETE FROM repositories WHERE id = :rid"),
                        {"rid": repo_b_id},
                    )
                    assert dele.rowcount == 0
                    await rls_sess.rollback()

                # 5. Cryptographic Attestation: SHA-256 only, then HMAC key rotation, then valid/tampered HMAC
                att_sha_only = build_signed_attestation(hmac_key=None)
                r_sha = await client.post(
                    "/api/v1/ingest/attestation",
                    headers={
                        "Authorization": f"Bearer {tok_a['ingestor']}",
                        "Idempotency-Key": f"idem-sha-{uuid.uuid4().hex}",
                    },
                    json={
                        "repo_slug": "alpha-org/qa-11x-hub",
                        "attestation": att_sha_only,
                    },
                )
                assert r_sha.status_code == 201
                assert r_sha.json()["signature_status"] == "VERIFIED_SHA256_ONLY"

                hmac_secret = "fake-live-repo-hmac-secret-11x"
                r_rot = await client.post(
                    f"/api/v1/repositories/{repo_a_id}/hmac-key",
                    headers={
                        "Authorization": f"Bearer {tok_a['owner']}",
                        "Idempotency-Key": f"idem-rot-{uuid.uuid4().hex}",
                    },
                    json={"hmac_key": hmac_secret},
                )
                assert r_rot.status_code == 200

                att_hmac_ok = build_signed_attestation(hmac_key=hmac_secret)
                r_hmac = await client.post(
                    "/api/v1/ingest/attestation",
                    headers={
                        "Authorization": f"Bearer {tok_a['ingestor']}",
                        "Idempotency-Key": f"idem-hmac-ok-{uuid.uuid4().hex}",
                    },
                    json={
                        "repo_slug": "alpha-org/qa-11x-hub",
                        "attestation": att_hmac_ok,
                    },
                )
                assert r_hmac.status_code == 201
                assert r_hmac.json()["signature_status"] == "VERIFIED_HMAC"

                # Tampered HMAC -> 422 + WORM entry recorded
                att_hmac_bad = dict(att_hmac_ok)
                att_hmac_bad["hmac_sha256"] = "0" * 64
                r_hmac_bad = await client.post(
                    "/api/v1/ingest/attestation",
                    headers={
                        "Authorization": f"Bearer {tok_a['ingestor']}",
                        "Idempotency-Key": f"idem-hmac-bad-{uuid.uuid4().hex}",
                    },
                    json={
                        "repo_slug": "alpha-org/qa-11x-hub",
                        "attestation": att_hmac_bad,
                    },
                )
                assert r_hmac_bad.status_code == 422
                assert r_hmac_bad.json()["signature_status"] == "SIGNATURE_MISMATCH"

                # Tampered SHA-256 -> 422 + WORM entry recorded
                att_sha_bad = dict(att_hmac_ok)
                att_sha_bad["worktree_clean"] = False
                r_sha_bad = await client.post(
                    "/api/v1/ingest/attestation",
                    headers={
                        "Authorization": f"Bearer {tok_a['ingestor']}",
                        "Idempotency-Key": f"idem-sha-bad-{uuid.uuid4().hex}",
                    },
                    json={
                        "repo_slug": "alpha-org/qa-11x-hub",
                        "attestation": att_sha_bad,
                    },
                )
                assert r_sha_bad.status_code == 422
                assert r_sha_bad.json()["signature_status"] == "SIGNATURE_MISMATCH"

                # 6. SARIF + fleet.lock + Dashboard Summary + Compliance CSV/JSON
                r_sarif = await client.post(
                    "/api/v1/ingest/sarif",
                    headers={
                        "Authorization": f"Bearer {tok_a['ingestor']}",
                        "Idempotency-Key": f"idem-sarif-{uuid.uuid4().hex}",
                    },
                    json={
                        "repo_slug": "alpha-org/qa-11x-hub",
                        "sarif": {
                            "version": "2.1.0",
                            "runs": [
                                {
                                    "tool": {"driver": {"name": "qa-11x-audit"}},
                                    "results": [
                                        {
                                            "ruleId": "SEC-14",
                                            "level": "error",
                                            "locations": [
                                                {
                                                    "physicalLocation": {
                                                        "artifactLocation": {
                                                            "uri": "backend/src/qa_hub/main.py"
                                                        }
                                                    }
                                                }
                                            ],
                                        }
                                    ],
                                }
                            ],
                        },
                    },
                )
                assert r_sarif.status_code == 201
                assert r_sarif.json()["high_count"] == 1

                canonical_fleet = {
                    "schema_version": "1.0",
                    "manifest_sha256": "sha256:" + ("1" * 64),
                    "certified_at": "2026-12-16T10:00:00Z",
                    "images": [
                        {
                            "id": "python-uv-3.15",
                            "group": "qa-11x",
                            "repo": "sinfallas/base-python-uv",
                            "tag": "3.15",
                            "digest": "sha256:" + ("a" * 64),
                            "platforms": ["linux/amd64", "linux/arm64"],
                            "certified": True,
                        }
                    ],
                }
                fleet_bytes = (json.dumps(canonical_fleet, indent=2) + "\n").encode(
                    "utf-8"
                )
                fleet_hmac = hmac.new(
                    hmac_secret.encode("utf-8"), fleet_bytes, hashlib.sha256
                ).hexdigest()
                valid_fleet_hmac = f"hmac-sha256:{fleet_hmac}  fleet.lock.json"
                bad_fleet_hmac = f"hmac-sha256:{'0' * 64}  fleet.lock.json"
                r_fleet = await client.post(
                    "/api/v1/ingest/fleet-lock",
                    headers={
                        "Authorization": f"Bearer {tok_a['ingestor']}",
                        "Idempotency-Key": f"idem-fleet-{uuid.uuid4().hex}",
                        "X-QA11X-Fleet-Hmac": valid_fleet_hmac,
                    },
                    json={
                        "repo_slug": "alpha-org/qa-11x-hub",
                        "fleet_lock": canonical_fleet,
                    },
                )
                assert r_fleet.status_code == 201
                assert r_fleet.json()["hmac_verified"] is True

                # Tampered fleet HMAC and retired v0.1.0 fleet lock fail closed (422)
                r_fleet_bad_hmac = await client.post(
                    "/api/v1/ingest/fleet-lock",
                    headers={
                        "Authorization": f"Bearer {tok_a['ingestor']}",
                        "Idempotency-Key": f"idem-fleet-bad-{uuid.uuid4().hex}",
                        "X-QA11X-Fleet-Hmac": bad_fleet_hmac,
                    },
                    json={
                        "repo_slug": "alpha-org/qa-11x-hub",
                        "fleet_lock": canonical_fleet,
                    },
                )
                assert r_fleet_bad_hmac.status_code == 422

                r_fleet_legacy = await client.post(
                    "/api/v1/ingest/fleet-lock",
                    headers={
                        "Authorization": f"Bearer {tok_a['ingestor']}",
                        "Idempotency-Key": f"idem-fleet-legacy-{uuid.uuid4().hex}",
                    },
                    json={
                        "repo_slug": "alpha-org/qa-11x-hub",
                        "fleet_lock": {
                            "schema_version": "0.1.0",
                            "fleet_version": "3.20.0",
                            "images": [
                                {
                                    "id": "python-uv-3.15",
                                    "repo": "sinfallas/base-python-uv",
                                    "tag": "3.15",
                                    "digest": "sha256:" + ("a" * 64),
                                    "status": "OK",
                                }
                            ],
                        },
                    },
                )
                assert r_fleet_legacy.status_code == 422

                summary_a = await client.get(
                    "/api/v1/dashboard/summary",
                    headers={"Authorization": f"Bearer {tok_a['auditor']}"},
                )
                assert summary_a.status_code == 200
                assert summary_a.json()["total_repositories"] == 1
                assert summary_a.json()["verified_hmac_count"] == 1
                assert summary_a.json()["sarif_high_total"] == 1

                # RBAC: ingestor cannot read dashboard, auditor cannot ingest
                assert (
                    await client.get(
                        "/api/v1/dashboard/summary",
                        headers={"Authorization": f"Bearer {tok_a['ingestor']}"},
                    )
                ).status_code == 403
                assert (
                    await client.post(
                        "/api/v1/ingest/sarif",
                        headers={
                            "Authorization": f"Bearer {tok_a['auditor']}",
                            "Idempotency-Key": f"idem-forb-{uuid.uuid4().hex}",
                        },
                        json={"repo_slug": "alpha-org/qa-11x-hub", "sarif": {}},
                    )
                ).status_code == 403

                # 7. WORM audit chain verification + immutability trigger test
                audit_rows = await client.get(
                    "/api/v1/audit-log",
                    headers={"Authorization": f"Bearer {tok_a['auditor']}"},
                )
                assert audit_rows.status_code == 200
                outcomes = [row["outcome"] for row in audit_rows.json()]
                assert "REJECTED" in outcomes

                verify_ok = await client.get(
                    "/api/v1/audit-log/verify-chain",
                    headers={"Authorization": f"Bearer {tok_a['auditor']}"},
                )
                assert verify_ok.status_code == 200
                assert verify_ok.json()["valid"] is True
                assert verify_ok.json()["checked_entries"] >= 6

                # Test WORM trigger rejects UPDATE and DELETE even under migration role
                mig_engine, mig_factory = create_engine_and_sessionmaker(migration_url)
                try:
                    async with mig_factory() as mig_sess:
                        with pytest.raises(DBAPIError, match="immutable \\(WORM\\)"):
                            await mig_sess.execute(
                                text(
                                    "UPDATE audit_log_worm SET outcome = 'FORGED' "
                                    "WHERE tenant_id = :tid"
                                ),
                                {"tid": str(tid_a)},
                            )
                        await mig_sess.rollback()

                        with pytest.raises(DBAPIError, match="immutable \\(WORM\\)"):
                            await mig_sess.execute(
                                text(
                                    "DELETE FROM audit_log_worm WHERE tenant_id = :tid"
                                ),
                                {"tid": str(tid_a)},
                            )
                        await mig_sess.rollback()

                        # Simulate direct tampering (bypassing trigger briefly) -> verify-chain MUST catch it!
                        first_row = (
                            (
                                await mig_sess.execute(
                                    text(
                                        "SELECT id, seq_num, outcome FROM audit_log_worm "
                                        "WHERE tenant_id = :tid ORDER BY seq_num ASC LIMIT 1"
                                    ),
                                    {"tid": str(tid_a)},
                                )
                            )
                            .mappings()
                            .one()
                        )
                        orig_outcome = first_row["outcome"]
                        try:
                            await mig_sess.execute(
                                text(
                                    "ALTER TABLE audit_log_worm "
                                    "DISABLE TRIGGER trg_audit_log_worm_immutable"
                                )
                            )
                            await mig_sess.execute(
                                text(
                                    "UPDATE audit_log_worm SET outcome = 'TAMPERED' "
                                    "WHERE id = :id"
                                ),
                                {"id": str(first_row["id"])},
                            )
                            await mig_sess.commit()

                            verify_tampered = await client.get(
                                "/api/v1/audit-log/verify-chain",
                                headers={"Authorization": f"Bearer {tok_a['auditor']}"},
                            )
                            assert verify_tampered.status_code == 200
                            assert verify_tampered.json()["valid"] is False
                            assert (
                                verify_tampered.json()["broken_seq_num"]
                                == first_row["seq_num"]
                            )
                        finally:
                            await mig_sess.execute(
                                text(
                                    "UPDATE audit_log_worm SET outcome = :orig "
                                    "WHERE id = :id"
                                ),
                                {"orig": orig_outcome, "id": str(first_row["id"])},
                            )
                            await mig_sess.execute(
                                text(
                                    "ALTER TABLE audit_log_worm "
                                    "ENABLE TRIGGER trg_audit_log_worm_immutable"
                                )
                            )
                            await mig_sess.commit()
                finally:
                    await mig_engine.dispose()

                # Verify compliance export endpoints
                exp_csv = await client.get(
                    "/api/v1/exports/compliance?format=csv",
                    headers={"Authorization": f"Bearer {tok_a['auditor']}"},
                )
                assert exp_csv.status_code == 200
                assert "alpha-org/qa-11x-hub" in exp_csv.text

                exp_json = await client.get(
                    "/api/v1/exports/compliance?format=json",
                    headers={"Authorization": f"Bearer {tok_a['auditor']}"},
                )
                assert exp_json.status_code == 200
                assert exp_json.json()["worm_chain"]["valid"] is True

                # REQ-001/REQ-002/REQ-003/REQ-004/REQ-005 live PG17 verification
                r_meta = await client.post(
                    "/api/v1/ingest/metadata",
                    headers={
                        "Authorization": f"Bearer {tok_a['ingestor']}",
                        "Idempotency-Key": f"idem-meta-{uuid.uuid4().hex}",
                    },
                    json={
                        "repo_slug": "alpha-org/qa-11x-hub",
                        "metadata": {
                            "schemaVersion": 3,
                            "tier": "enterprise",
                            "stacks": ["fastapi", "vue3"],
                        },
                        "qa11x_version": "3.20.1",
                    },
                )
                assert r_meta.status_code == 201
                assert r_meta.json()["stacks"] == ["fastapi", "vue3"]

                r_ci = await client.post(
                    "/api/v1/ingest/ci-gate",
                    headers={
                        "Authorization": f"Bearer {tok_a['ingestor']}",
                        "Idempotency-Key": f"idem-ci-{uuid.uuid4().hex}",
                    },
                    json={
                        "repo_slug": "alpha-org/qa-11x-hub",
                        "ci_gate": {
                            "schema_version": "1.0.0",
                            "provider": "gitlab",
                            "tier": "enterprise",
                            "lang": "en",
                            "verdict": "PASS",
                            "exit_code": 0,
                            "mutation_msi_pct": 89.5,
                            "mutation_mode": "incremental",
                        },
                    },
                )
                assert r_ci.status_code == 201
                assert r_ci.json()["mutation_msi_pct"] == 89.5
                assert r_ci.json()["mutation_mode"] == "incremental"

                # REQ-004 live PG17 RLS isolation on /api/v1/trends/*
                r_tr = await client.get(
                    f"/api/v1/trends/summary?window=30d&repo_id={repo_a_id}",
                    headers={"Authorization": f"Bearer {tok_a['auditor']}"},
                )
                assert r_tr.status_code == 200
                assert r_tr.json()["latest_mutation_msi_pct"] == 89.5

                r_tr_cross = await client.get(
                    f"/api/v1/trends/summary?window=30d&repo_id={repo_a_id}",
                    headers={"Authorization": f"Bearer {tok_b['auditor']}"},
                )
                assert r_tr_cross.status_code == 404

                r_tr_msi = await client.get(
                    "/api/v1/trends/coverage-msi?window=30d",
                    headers={"Authorization": f"Bearer {tok_a['auditor']}"},
                )
                assert r_tr_msi.status_code == 200
                assert len(r_tr_msi.json()["points"]) >= 1

                r_tr_drift = await client.get(
                    "/api/v1/trends/fleet-drift?window=30d",
                    headers={"Authorization": f"Bearer {tok_a['auditor']}"},
                )
                assert r_tr_drift.status_code == 200
                assert len(r_tr_drift.json()["points"]) >= 1

                r_tr_mttr = await client.get(
                    "/api/v1/trends/sarif-mttr?window=30d",
                    headers={"Authorization": f"Bearer {tok_a['auditor']}"},
                )
                assert r_tr_mttr.status_code == 200

                assert (await client.get("/metrics")).status_code == 401
                assert (
                    await client.get(
                        "/metrics",
                        headers={"Authorization": f"Bearer {tok_a['owner']}"},
                    )
                ).status_code == 200

                # H-04: Live PG17 RLS isolation for repositories.cosign_public_key_pem & WORM checkpoint
                await _verify_cosign_key_rls_isolation(
                    client, runtime_factory, tid_a, tid_b, tok_a, tok_b, repo_a_id
                )
                await _verify_audit_checkpoint_rls_isolation(
                    client, tid_a, tid_b, tok_a, tok_b
                )
    finally:
        await redis_client.aclose()
        await runtime_engine.dispose()


def _generate_ec_pem_pair() -> tuple[str, str]:
    priv = ec.generate_private_key(ec.SECP256R1())
    pub_pem = (
        priv.public_key()
        .public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        .decode("utf-8")
    )
    priv_pem = priv.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode("utf-8")
    return pub_pem, priv_pem


async def _verify_cosign_key_rls_isolation(
    client: AsyncClient,
    runtime_factory: async_sessionmaker[AsyncSession],
    tid_a: uuid.UUID,
    tid_b: uuid.UUID,
    tok_a: dict[str, str],
    tok_b: dict[str, str],
    repo_a_id: str,
) -> None:
    pub_pem_a, priv_pem_a = _generate_ec_pem_pair()
    pub_pem_b, _ = _generate_ec_pem_pair()

    # SEC-06: private PEM rejected with 422
    r_priv = await client.post(
        f"/api/v1/repositories/{repo_a_id}/cosign-key",
        headers={
            "Authorization": f"Bearer {tok_a['owner']}",
            "Idempotency-Key": f"idem-cosign-priv-{uuid.uuid4().hex}",
        },
        json={"cosign_public_key_pem": priv_pem_a},
    )
    assert r_priv.status_code == 422

    # Tenant A registers its public key
    r_ok = await client.post(
        f"/api/v1/repositories/{repo_a_id}/cosign-key",
        headers={
            "Authorization": f"Bearer {tok_a['owner']}",
            "Idempotency-Key": f"idem-cosign-ok-{uuid.uuid4().hex}",
        },
        json={"cosign_public_key_pem": pub_pem_a},
    )
    assert r_ok.status_code == 200
    assert r_ok.json()["cosign_configured"] is True
    assert r_ok.json()["public_key_sha256"] == compute_public_key_sha256(
        pub_pem_a.strip() + "\n"
    )

    # Tenant B cannot overwrite Tenant A's cosign key via HTTP -> 404
    r_cross = await client.post(
        f"/api/v1/repositories/{repo_a_id}/cosign-key",
        headers={
            "Authorization": f"Bearer {tok_b['owner']}",
            "Idempotency-Key": f"idem-cosign-cross-{uuid.uuid4().hex}",
        },
        json={"cosign_public_key_pem": pub_pem_b},
    )
    assert r_cross.status_code == 404

    # Direct PG17 RLS isolation as app_runtime_user on repositories.cosign_public_key_pem
    async with runtime_factory() as rls_sess:
        await apply_rls_tenant_context(rls_sess, tid_b)
        read_a_as_b = (
            await rls_sess.execute(
                text("SELECT cosign_public_key_pem FROM repositories WHERE id = :rid"),
                {"rid": repo_a_id},
            )
        ).fetchall()
        assert read_a_as_b == []

        upd_a_as_b = await rls_sess.execute(
            text(
                "UPDATE repositories SET cosign_public_key_pem = :pem WHERE id = :rid"
            ),
            {"pem": pub_pem_b, "rid": repo_a_id},
        )
        assert upd_a_as_b.rowcount == 0
        await rls_sess.rollback()

    async with runtime_factory() as verify_sess:
        await apply_rls_tenant_context(verify_sess, tid_a)
        stored_pem = (
            await verify_sess.execute(
                text("SELECT cosign_public_key_pem FROM repositories WHERE id = :rid"),
                {"rid": repo_a_id},
            )
        ).scalar_one()
        assert stored_pem == pub_pem_a.strip() + "\n"
        await verify_sess.rollback()


async def _verify_audit_checkpoint_rls_isolation(
    client: AsyncClient,
    tid_a: uuid.UUID,
    tid_b: uuid.UUID,
    tok_a: dict[str, str],
    tok_b: dict[str, str],
) -> None:
    r_cp_a = await client.get(
        "/api/v1/audit-log/checkpoint",
        headers={"Authorization": f"Bearer {tok_a['auditor']}"},
    )
    assert r_cp_a.status_code == 200
    cp_a = r_cp_a.json()
    assert cp_a["schema_version"] == "1.0.0"
    assert cp_a["tenant_id"] == str(tid_a)
    assert cp_a["valid"] is True
    assert cp_a["entry_count"] >= 7
    assert cp_a["checkpoint_sha256"] == compute_checkpoint_digest(
        {
            "schema_version": cp_a["schema_version"],
            "tenant_id": cp_a["tenant_id"],
            "valid": cp_a["valid"],
            "seq_num": cp_a["seq_num"],
            "entry_count": cp_a["entry_count"],
            "latest_hash": cp_a["latest_hash"],
        }
    )

    # Tenant B checkpoint sees strictly Tenant B's WORM chain (1 entry, distinct hash)
    r_cp_b = await client.get(
        "/api/v1/audit-log/checkpoint",
        headers={"Authorization": f"Bearer {tok_b['auditor']}"},
    )
    assert r_cp_b.status_code == 200
    cp_b = r_cp_b.json()
    assert cp_b["tenant_id"] == str(tid_b)
    assert cp_b["valid"] is True
    assert cp_b["entry_count"] == 1
    assert cp_b["latest_hash"] != cp_a["latest_hash"]
    assert cp_b["checkpoint_sha256"] != cp_a["checkpoint_sha256"]
    assert cp_b["checkpoint_sha256"] == compute_checkpoint_digest(
        {
            "schema_version": cp_b["schema_version"],
            "tenant_id": cp_b["tenant_id"],
            "valid": cp_b["valid"],
            "seq_num": cp_b["seq_num"],
            "entry_count": cp_b["entry_count"],
            "latest_hash": cp_b["latest_hash"],
        }
    )

    # Ingestor role forbidden on WORM checkpoint
    r_cp_forb = await client.get(
        "/api/v1/audit-log/checkpoint",
        headers={"Authorization": f"Bearer {tok_a['ingestor']}"},
    )
    assert r_cp_forb.status_code == 403
