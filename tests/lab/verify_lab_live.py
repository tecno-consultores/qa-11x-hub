# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Isolated live Compose lab verifying PG17 FORCE RLS, WORM immutability, KeyDB rate-limit & revocation.

Covers REQ-001, REQ-002, REQ-003, REQ-004, REQ-005, and REQ-007 under QA_OFFLINE=1 (internal: true).
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
import sys
import uuid
from datetime import UTC, datetime

from httpx import ASGITransport, AsyncClient
from redis.asyncio import Redis
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from qa_hub.config import Settings
from qa_hub.db.session import create_engine_and_sessionmaker
from qa_hub.main import AppOverrides, create_app
from qa_hub.security.rbac import Role, hash_api_token, token_prefix
from qa_hub.security.vault import VaultService

_ALL_RLS_TABLES = (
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


async def _seed_tenant(migration_url: str, slug: str) -> tuple[uuid.UUID, dict[str, tuple[uuid.UUID, str]]]:
    engine, factory = create_engine_and_sessionmaker(migration_url)
    tenant_id = uuid.uuid4()
    tokens: dict[str, tuple[uuid.UUID, str]] = {
        "owner": (uuid.uuid4(), f"fake-live-{slug}-owner-{uuid.uuid4().hex}"),
        "auditor": (uuid.uuid4(), f"fake-live-{slug}-auditor-{uuid.uuid4().hex}"),
        "ingestor": (uuid.uuid4(), f"fake-live-{slug}-ingestor-{uuid.uuid4().hex}"),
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
                    "name": f"Lab {slug}",
                    "created_at": datetime.now(UTC),
                },
            )
            for role_name, (tok_id, raw_tok) in tokens.items():
                await session.execute(
                    text(
                        "INSERT INTO api_tokens "
                        "(id, tenant_id, token_hash, token_prefix, role, label, created_at) "
                        "VALUES (:id, :tid, :h, :prefix, :role, :label, :created_at)"
                    ),
                    {
                        "id": str(tok_id),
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


async def _verify_pg17_rls_and_worm(runtime_url: str) -> None:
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
            by_tbl = {row["relname"]: row for row in rows}
            for tbl in _ALL_RLS_TABLES:
                assert by_tbl[tbl]["relrowsecurity"] is True, tbl
                assert by_tbl[tbl]["relforcerowsecurity"] is True, tbl
    finally:
        await engine.dispose()


async def _verify_worm_trigger_blocks_mutation(runtime_url: str, tenant_id: uuid.UUID) -> None:
    engine, factory = create_engine_and_sessionmaker(runtime_url)
    try:
        async with factory() as session:
            await session.execute(
                text("SELECT set_config('app.current_tenant_id', :tid, true)"),
                {"tid": str(tenant_id)},
            )
            try:
                await session.execute(
                    text("UPDATE audit_log_worm SET outcome = 'TAMPERED'")
                )
            except DBAPIError:
                await session.rollback()
            else:
                raise AssertionError("WORM UPDATE must fail")
    finally:
        await engine.dispose()


async def _run_live_lab() -> None:
    runtime_url = os.environ["DATABASE_URL"]
    migration_url = os.environ["MIGRATION_DATABASE_URL"]
    redis_url = os.environ["REDIS_URL"]

    await _verify_pg17_rls_and_worm(runtime_url)
    tid_a, tok_a = await _seed_tenant(migration_url, f"lab-a-{uuid.uuid4().hex[:6]}")
    _tid_b, tok_b = await _seed_tenant(migration_url, f"lab-b-{uuid.uuid4().hex[:6]}")

    vault_key = base64.b64encode(b"live-lab-vault-key-32-bytes-ok!!").decode("ascii")
    settings = Settings(
        APP_ENV="qa_test",
        DATABASE_URL=runtime_url,
        REDIS_URL=redis_url,
        HUB_VAULT_KEY=vault_key,
        HUB_LATEST_QA11X_VERSION="3.23.1",
        HUB_RATE_LIMIT_AUTH_FAIL_MAX=3,
        HUB_RATE_LIMIT_INGEST_MAX=2,
    )
    engine, factory = create_engine_and_sessionmaker(runtime_url)
    redis_client = Redis.from_url(redis_url, decode_responses=True)
    app = create_app(
        AppOverrides(
            settings=settings,
            session_factory=factory,
            cache=redis_client,
            vault=VaultService.from_settings(settings),
        )
    )
    try:
        async with app.router.lifespan_context(app):
            async with AsyncClient(
                transport=ASGITransport(app=app), base_url="http://lab-live"
            ) as client:
                owner_a = tok_a["owner"][1]
                ingestor_a_id, ingestor_a = tok_a["ingestor"]
                owner_b = tok_b["owner"][1]

                # 1. /metrics isolated from unauthenticated & non-owner; allowed for owner
                assert (await client.get("/metrics")).status_code == 401
                assert (
                    await client.get(
                        "/metrics", headers={"Authorization": f"Bearer {ingestor_a}"}
                    )
                ).status_code == 403
                assert (
                    await client.get(
                        "/metrics", headers={"Authorization": f"Bearer {owner_a}"}
                    )
                ).status_code == 200

                # 2. Duplicate JSON key rejected (422)
                dup_resp = await client.post(
                    "/api/v1/repositories",
                    headers={
                        "Authorization": f"Bearer {owner_a}",
                        "Idempotency-Key": f"lab-dup-{uuid.uuid4().hex}",
                        "Content-Type": "application/json",
                    },
                    content=b'{"slug":"a/b","slug":"a/c","display_name":"Dup"}',
                )
                assert dup_resp.status_code == 422

                # 3. Create repo + cross-tenant RLS isolation + R1/R2/R6 + new endpoints
                repo_idem = f"lab-repo-{uuid.uuid4().hex}"
                r_create = await client.post(
                    "/api/v1/repositories",
                    headers={
                        "Authorization": f"Bearer {owner_a}",
                        "Idempotency-Key": repo_idem,
                    },
                    json={
                        "slug": "lab-org/live-repo",
                        "display_name": "Live Lab Repo",
                        "declared_tier": "enterprise",
                        "qa11x_version": "3.23.1",
                    },
                )
                assert r_create.status_code == 201
                repo_id = r_create.json()["repository_id"]

                # Replay -> 200; conflict -> 409; Tenant B cannot read Tenant A -> 404
                r_rep = await client.post(
                    "/api/v1/repositories",
                    headers={
                        "Authorization": f"Bearer {owner_a}",
                        "Idempotency-Key": repo_idem,
                    },
                    json={
                        "slug": "lab-org/live-repo",
                        "display_name": "Live Lab Repo",
                        "declared_tier": "enterprise",
                        "qa11x_version": "3.23.1",
                    },
                )
                assert r_rep.status_code == 200
                assert r_rep.headers["X-Idempotency-Replayed"] == "true"
                assert (
                    await client.get(
                        f"/api/v1/repositories/{repo_id}",
                        headers={"Authorization": f"Bearer {owner_b}"},
                    )
                ).status_code == 404

                # R1 attestation with manifest_sha256: null
                core = {
                    "schema_version": 1,
                    "generated_at_utc": "2026-12-14T10:00:00Z",
                    "git_head_sha": "a" * 40,
                    "git_tree_sha": "b" * 40,
                    "worktree_clean": True,
                    "manifest_sha256": None,
                    "verdict": "APTO PARA MERGE",
                    "risk_level": "BAJO",
                    "changed_files": ["backend/src/qa_hub/main.py"],
                    "ast_dependents": [],
                    "qa_evidence_stages": ["lint", "unit"],
                    "release_gate": {"decision": "GO", "scope": "full"},
                    "diff_coverage": {
                        "status": "PASS",
                        "line_coverage_pct": 98.0,
                        "branch_coverage_pct": 96.0,
                    },
                    "breaker_health": {
                        "blocked": False,
                        "max_streak": 0,
                        "total_oscillations": 0,
                    },
                    "blocking_reasons": [],
                }
                canon = json.dumps(
                    core, sort_keys=True, separators=(",", ":"), ensure_ascii=False
                )
                att = {
                    **core,
                    "attestation_sha256": hashlib.sha256(canon.encode()).hexdigest(),
                }
                r_att = await client.post(
                    "/api/v1/ingest/attestation",
                    headers={
                        "Authorization": f"Bearer {ingestor_a}",
                        "Idempotency-Key": f"lab-att-{uuid.uuid4().hex}",
                    },
                    json={"repo_slug": "lab-org/live-repo", "attestation": att},
                )
                assert r_att.status_code == 201

                # Second ingest succeeds, third triggers KeyDB /api/v1/ingest/* rate limit (429)
                r_meta = await client.post(
                    "/api/v1/ingest/metadata",
                    headers={
                        "Authorization": f"Bearer {ingestor_a}",
                        "Idempotency-Key": f"lab-meta-{uuid.uuid4().hex}",
                    },
                    json={
                        "repo_slug": "lab-org/live-repo",
                        "metadata": {
                            "schemaVersion": 3,
                            "tier": "enterprise",
                            "stacks": ["fastapi", "vue3"],
                        },
                        "qa11x_version": "3.23.1",
                    },
                )
                assert r_meta.status_code == 201

                r_ingest_rl = await client.post(
                    "/api/v1/ingest/ci-gate",
                    headers={
                        "Authorization": f"Bearer {ingestor_a}",
                        "Idempotency-Key": f"lab-ci-rl-{uuid.uuid4().hex}",
                    },
                    json={
                        "repo_slug": "lab-org/live-repo",
                        "ci_gate": {
                            "schema_version": "1.0.0",
                            "provider": "gitlab",
                            "tier": "enterprise",
                            "lang": "en",
                            "verdict": "PASS",
                            "exit_code": 0,
                        },
                    },
                )
                assert r_ingest_rl.status_code == 429
                assert "Retry-After" in r_ingest_rl.headers
                assert r_ingest_rl.headers["X-Frame-Options"] == "DENY"

                # Owner revokes ingestor_a token -> subsequent call returns 401
                r_rev_cross = await client.post(
                    f"/api/v1/tokens/{ingestor_a_id}/revoke",
                    headers={
                        "Authorization": f"Bearer {owner_b}",
                        "Idempotency-Key": f"lab-rev-cross-{uuid.uuid4().hex}",
                    },
                    json={"reason": "cross-tenant attempt"},
                )
                assert r_rev_cross.status_code == 404

                r_rev = await client.post(
                    f"/api/v1/tokens/{ingestor_a_id}/revoke",
                    headers={
                        "Authorization": f"Bearer {owner_a}",
                        "Idempotency-Key": f"lab-rev-{uuid.uuid4().hex}",
                    },
                    json={"reason": "rotation"},
                )
                assert r_rev.status_code == 200
                assert r_rev.json()["revoked"] is True

                r_post_rev = await client.post(
                    "/api/v1/ingest/ci-gate",
                    headers={
                        "Authorization": f"Bearer {ingestor_a}",
                        "Idempotency-Key": f"lab-postrev-{uuid.uuid4().hex}",
                    },
                    json={"repo_slug": "lab-org/live-repo", "ci_gate": {}},
                )
                assert r_post_rev.status_code == 401

                # Trigger 401 rate-limit per forwarded client IP behind proxy (H-04)
                ip_a = "198.51.100.10"
                ip_b = "198.51.100.20"
                statuses = []
                for _ in range(4):
                    resp = await client.get(
                        "/api/v1/dashboard/summary",
                        headers={
                            "Authorization": "Bearer fake-bad-token-1234567890",
                            "X-Forwarded-For": ip_a,
                        },
                    )
                    statuses.append(resp.status_code)
                    if resp.status_code == 429:
                        assert "Retry-After" in resp.headers
                        assert resp.headers["X-Frame-Options"] == "DENY"
                assert 429 in statuses

                # Prepending spoofed IP cannot bypass IP A's 429
                r_spoof_a = await client.get(
                    "/api/v1/dashboard/summary",
                    headers={
                        "Authorization": "Bearer fake-bad-token-1234567890",
                        "X-Forwarded-For": f"203.0.113.99, {ip_a}",
                    },
                )
                assert r_spoof_a.status_code == 429

                # Distinct forwarded client IP B is NOT blocked by IP A's 429
                r_ip_b_ok = await client.get(
                    "/api/v1/dashboard/summary",
                    headers={
                        "Authorization": f"Bearer {owner_a}",
                        "X-Forwarded-For": ip_b,
                    },
                )
                assert r_ip_b_ok.status_code == 200
                r_ip_b_401 = await client.get(
                    "/api/v1/dashboard/summary",
                    headers={
                        "Authorization": "Bearer fake-bad-token-1234567890",
                        "X-Forwarded-For": ip_b,
                    },
                )
                assert r_ip_b_401.status_code == 401

                # Verify WORM chain integrity and PG17 WORM immutability trigger
                await redis_client.delete(
                    f"rl:auth401:{ip_a}",
                    f"rl:auth401:{ip_b}",
                    "rl:auth401:127.0.0.1",
                    "rl:auth401:unknown",
                )
                r_chain = await client.get(
                    "/api/v1/audit-log/verify-chain",
                    headers={"Authorization": f"Bearer {owner_a}"},
                )
                assert r_chain.status_code == 200
                assert r_chain.json()["valid"] is True

        await _verify_worm_trigger_blocks_mutation(runtime_url, tid_a)
    finally:
        await redis_client.aclose()
        await engine.dispose()
    print("OK: qa-11x-hub isolated live Compose lab PASSED (PG17 RLS/WORM/KeyDB verified)")


if __name__ == "__main__":
    asyncio.run(_run_live_lab())
    sys.exit(0)
