# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Unit tests for v0.2.0-v0.3.0 governance ingestion, dedup, rate limiting, and hardening.

Traceability: REQ-001, REQ-002, REQ-003, REQ-004, REQ-005, REQ-006, REQ-008, REQ-009.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import uuid
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from conftest import InMemoryCache, make_vault_key_b64
from httpx import ASGITransport, AsyncClient

from qa_hub.api.deps import _resolve_client_id
from qa_hub.config import Settings, validate_production_secrets
from qa_hub.db.models import (
    ApiToken,
    CiGateRun,
    ComplianceManifest,
    Repository,
    SarifFinding,
)
from qa_hub.domain.attestation import SignatureStatus
from qa_hub.domain.governance import (
    GovernancePayloadError,
    parse_ci_gate_result,
    parse_repo_metadata,
    verify_compliance_manifest,
)
from qa_hub.domain.sarif import SarifFindingMeta
from qa_hub.main import AppOverrides, create_app
from qa_hub.schemas.ingest import (
    CiGateIngestIn,
    CiGateIngestOut,
    ComplianceManifestIngestIn,
    ComplianceManifestIngestOut,
    MetadataIngestIn,
    MetadataIngestOut,
)
from qa_hub.schemas.tokens import TokenRevokeOut
from qa_hub.security.json_strict import DuplicateJsonKeyError, loads_strict_json
from qa_hub.security.rbac import AuthContext, AuthorizationError
from qa_hub.security.vault import VaultAadContext, VaultService
from qa_hub.services.auth_service import revoke_api_token
from qa_hub.services.dashboard_service import (
    build_compliance_csv,
    build_compliance_json,
    build_dashboard_summary,
)
from qa_hub.services.governance_ingest_service import (
    GovernanceIngestContext,
    ingest_ci_gate,
    ingest_compliance_manifest,
    ingest_metadata,
    sync_sarif_findings,
)
from qa_hub.services.rate_limit import (
    RateLimitExceededError,
    _decode_int,
    check_auth_failure_limit,
    enforce_ingest_rate_limit,
    record_auth_failure,
)
from qa_hub.services.repo_service import ResourceNotFoundError, get_repository_detail


def _scalar_res(value: Any) -> MagicMock:
    res = MagicMock()
    res.scalar_one_or_none.return_value = value
    return res


def _scalars_res(values: list[Any]) -> MagicMock:
    res = MagicMock()
    res.scalars.return_value.all.return_value = values
    return res


def _mappings_all(values: list[dict[str, Any]]) -> MagicMock:
    res = MagicMock()
    res.mappings.return_value.all.return_value = values
    return res


def _mappings_first(value: dict[str, Any] | None) -> MagicMock:
    res = MagicMock()
    res.mappings.return_value.first.return_value = value
    return res


def _fake_session(results: list[Any]) -> MagicMock:
    queue = list(results)
    sess = MagicMock()
    sess.sync_session = MagicMock()
    sess.sync_session.info = {}
    sess.added = []
    sess.add = MagicMock(side_effect=lambda obj: sess.added.append(obj))
    sess.flush = AsyncMock()
    sess.commit = AsyncMock()
    sess.rollback = AsyncMock()

    async def _exec(_stmt: Any, _params: Any = None) -> Any:
        return queue.pop(0) if queue else _scalar_res(None)

    sess.execute = AsyncMock(side_effect=_exec)
    return sess


def _build_bundle_manifest(
    *, hmac_key: str | None = None, resolved_counts: dict[str, int] | None = None
) -> dict[str, Any]:
    core: dict[str, Any] = {
        "schema_version": 1,
        "bundle_version": "0.2.0",
        "generated_at_utc": "2026-12-14T10:00:00Z",
        "repository": "tecno-consultores/qa-11x-hub",
        "commit_sha": "a" * 40,
        "verdict": "APTO PARA MERGE",
        "files": [
            {
                "path": "oscal-assessment-results.json",
                "sha256": "1" * 64,
                "size_bytes": 1024,
            }
        ],
    }
    if resolved_counts is not None:
        core["resolved_counts"] = resolved_counts
    canon = json.dumps(core, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    manifest: dict[str, Any] = {
        **core,
        "manifest_sha256": hashlib.sha256(canon.encode()).hexdigest(),
    }
    if hmac_key is not None:
        manifest["hmac_sha256"] = hmac.new(
            hmac_key.encode(), canon.encode(), hashlib.sha256
        ).hexdigest()
    return manifest


def _sample_posture_row(idx: int) -> dict[str, Any]:
    return {
        "repository_id": uuid.uuid4(),
        "slug": f"org/repo-{idx:03d}",
        "display_name": f"Repo {idx}",
        "declared_tier": "enterprise",
        "qa11x_version": "3.20.1",
        "hmac_configured": True,
        "fleet_lock_sha256": None,
        "fleet_version": None,
        "fleet_drift_count": 0,
        "latest_verdict": "APTO PARA MERGE",
        "latest_risk_level": "BAJO",
        "latest_signature_status": "VERIFIED_HMAC",
        "latest_line_coverage_pct": 98.0,
        "latest_branch_coverage_pct": 96.0,
        "latest_attestation_at": datetime.now(UTC),
        "latest_git_head_sha": "a" * 40,
        "latest_sarif_critical": 0,
        "latest_sarif_high": 0,
        "latest_sarif_medium": 0,
        "latest_sarif_low": 0,
        "latest_suppression_count": 0,
        "stacks": ["fastapi"],
        "latest_ci_gate_verdict": "PASS",
        "latest_ci_gate_provider": "gitlab",
        "latest_ci_gate_at": datetime.now(UTC),
        "latest_compliance_verdict": "APTO PARA MERGE",
        "latest_compliance_sha256": "f" * 64,
        "latest_compliance_at": datetime.now(UTC),
    }


def test_req_004_metadata_and_ci_gate_domain_validators() -> None:  # REQ-004
    meta = parse_repo_metadata(
        {
            "schemaVersion": 3,
            "tier": "enterprise",
            "stacks": ["vue3", "fastapi", "fastapi"],
            "ruleZeroEphemeralDocker": True,
            "governanceDocs": {"ROADMAP.md": "enabled"},
        },
        override_qa11x_version="3.20.1",
    )
    assert meta.declared_tier == "enterprise"
    assert meta.stacks == ["fastapi", "vue3"]
    assert meta.qa11x_version == "3.20.1"

    with pytest.raises(GovernancePayloadError, match="metadata"):
        parse_repo_metadata({"schemaVersion": 2, "tier": "enterprise"})
    with pytest.raises(GovernancePayloadError, match="ruleZeroEphemeralDocker"):
        parse_repo_metadata(
            {
                "schemaVersion": 3,
                "tier": "enterprise",
                "ruleZeroEphemeralDocker": False,
            }
        )
    with pytest.raises(GovernancePayloadError, match="governanceDocs"):
        parse_repo_metadata(
            {
                "schemaVersion": 3,
                "tier": "enterprise",
                "governanceDocs": {"ROADMAP.md": "present"},
            }
        )

    gate = parse_ci_gate_result(
        {
            "schema_version": "1.0.0",
            "provider": "gitlab",
            "tier": "enterprise",
            "lang": "en",
            "verdict": "PASS",
            "exit_code": 0,
            "sarif_path": ".agents/artifacts/audit.sarif",
        }
    )
    assert gate.verdict == "PASS"
    with pytest.raises(GovernancePayloadError, match="ci_gate_result"):
        parse_ci_gate_result({"schema_version": "2.0.0"})
    with pytest.raises(GovernancePayloadError, match="path traversal"):
        parse_ci_gate_result(
            {
                "schema_version": "1.0.0",
                "provider": "gitlab",
                "tier": "enterprise",
                "lang": "en",
                "verdict": "PASS",
                "exit_code": 0,
                "sarif_path": "../../etc/passwd",
            }
        )


def test_req_004_compliance_manifest_domain_verification() -> None:  # REQ-004
    secret = "fake-compliance-hmac-secret-11x"
    valid_sha = _build_bundle_manifest(resolved_counts={"oscal": 1})
    res_sha = verify_compliance_manifest(valid_sha, repo_hmac_key=None)
    assert res_sha.signature_status == SignatureStatus.VERIFIED_SHA256_ONLY
    assert res_sha.resolved_counts == {"oscal": 1}

    valid_hmac = _build_bundle_manifest(hmac_key=secret)
    res_hmac = verify_compliance_manifest(valid_hmac, repo_hmac_key=secret.encode())
    assert res_hmac.signature_status == SignatureStatus.VERIFIED_HMAC

    tampered = {**valid_sha, "verdict": "BLOQUEADO"}
    with pytest.raises(GovernancePayloadError, match="manifest_sha256 mismatch"):
        verify_compliance_manifest(tampered)

    with pytest.raises(GovernancePayloadError, match="missing required hmac"):
        verify_compliance_manifest(valid_sha, repo_hmac_key=secret.encode())

    bad_hmac = {**valid_hmac, "hmac_sha256": "0" * 64}
    with pytest.raises(GovernancePayloadError, match="hmac_sha256 verification failed"):
        verify_compliance_manifest(bad_hmac, repo_hmac_key=secret.encode())

    with pytest.raises(GovernancePayloadError, match="SEC-06"):
        verify_compliance_manifest({**valid_sha, "snippet": {"text": "code"}})

    with pytest.raises(GovernancePayloadError, match=r"bundle-manifest\.json"):
        verify_compliance_manifest({"schema_version": 2})


async def test_req_003_sync_sarif_findings_dedup_and_aging(
    ingestor_auth: AuthContext,
) -> None:  # REQ-003
    repo_id = uuid.uuid4()
    past = datetime.now(UTC) - timedelta(days=5)
    existing_sup = SarifFinding(
        id=uuid.uuid4(),
        tenant_id=ingestor_auth.tenant_id,
        repository_id=repo_id,
        fingerprint="a" * 64,
        rule_id="INFO-01",
        severity="low",
        artifact_uri="src/a.py",
        start_line=10,
        is_suppressed=True,
        suppression_justification="ADR-001",
        status="SUPPRESSED",
        occurrences=1,
        first_seen_at=past,
        last_seen_at=past,
        suppression_first_seen_at=past,
    )
    existing_stale = SarifFinding(
        id=uuid.uuid4(),
        tenant_id=ingestor_auth.tenant_id,
        repository_id=repo_id,
        fingerprint="b" * 64,
        rule_id="SEC-01",
        severity="high",
        artifact_uri="src/old.py",
        start_line=1,
        is_suppressed=False,
        suppression_justification=None,
        status="OPEN",
        occurrences=1,
        first_seen_at=past,
        last_seen_at=past,
        suppression_first_seen_at=None,
    )
    existing_open = SarifFinding(
        id=uuid.uuid4(),
        tenant_id=ingestor_auth.tenant_id,
        repository_id=repo_id,
        fingerprint="d" * 64,
        rule_id="SEC-02",
        severity="medium",
        artifact_uri="src/open.py",
        start_line=4,
        is_suppressed=False,
        suppression_justification=None,
        status="OPEN",
        occurrences=1,
        first_seen_at=past,
        last_seen_at=past,
        suppression_first_seen_at=None,
    )
    sess = _fake_session([_scalars_res([existing_sup, existing_stale, existing_open])])
    findings = (
        SarifFindingMeta("a" * 64, "INFO-01", "low", "src/a.py", 10, True, "ADR-001"),
        SarifFindingMeta("d" * 64, "SEC-02", "medium", "src/open.py", 4, False, None),
        SarifFindingMeta("c" * 64, "SEC-08", "high", "src/new.py", 7, False, None),
    )
    stats = await sync_sarif_findings(sess, ingestor_auth, repo_id, findings)
    assert stats.new_findings == 1
    assert stats.deduplicated == 2
    assert stats.max_suppression_age_days >= 5
    assert existing_stale.status == "RESOLVED"
    assert existing_sup.occurrences == 2


async def test_req_004_governance_ingest_services_and_repo_detail(
    ingestor_auth: AuthContext,
    auditor_auth: AuthContext,
    vault_service: VaultService,
) -> None:  # REQ-004
    repo_id = uuid.uuid4()
    aad = VaultAadContext(
        tenant_id=str(ingestor_auth.tenant_id), purpose=f"repo-hmac:{repo_id}"
    )
    blob = vault_service.encrypt(b"fake-repo-hmac-secret-1234", aad)
    repo = Repository(
        id=repo_id,
        tenant_id=ingestor_auth.tenant_id,
        slug="tecno-consultores/qa-11x-hub",
        display_name="QA-11X Hub",
        declared_tier="standard",
        qa11x_version="3.20.0",
        stacks=[],
        hmac_key_ciphertext=blob.ciphertext_b64,
        hmac_key_nonce=blob.nonce_b64,
        hmac_key_kid=blob.kid,
        fleet_drift_count=0,
        created_at=datetime.now(UTC),
        updated_at=datetime.now(UTC),
    )
    ctx = GovernanceIngestContext(
        auth=ingestor_auth, idempotency_key="idem-gov-0001", vault=vault_service
    )

    meta_out = await ingest_metadata(
        _fake_session([_scalar_res(repo), _scalar_res(None), _scalar_res(None)]),
        ctx,
        MetadataIngestIn(
            repo_slug=repo.slug,
            metadata={"schemaVersion": 3, "tier": "enterprise", "stacks": ["fastapi"]},
            qa11x_version="3.20.1",
        ),
    )
    assert meta_out.declared_tier == "enterprise"
    assert meta_out.qa11x_version == "3.20.1"

    with pytest.raises(ResourceNotFoundError):
        await ingest_metadata(
            _fake_session([_scalar_res(None)]),
            ctx,
            MetadataIngestIn(
                repo_slug="org/missing",
                metadata={"schemaVersion": 3, "tier": "standard"},
            ),
        )

    signed_man = _build_bundle_manifest(hmac_key="fake-repo-hmac-secret-1234")
    comp_out = await ingest_compliance_manifest(
        _fake_session([_scalar_res(repo), _scalar_res(None), _scalar_res(None)]),
        ctx,
        ComplianceManifestIngestIn(repo_slug=repo.slug, manifest=signed_man),
    )
    assert comp_out.signature_status == "VERIFIED_HMAC"

    rej_sess = _fake_session([_scalar_res(repo), _scalar_res(None), _scalar_res(None)])
    with pytest.raises(GovernancePayloadError):
        await ingest_compliance_manifest(
            rej_sess,
            ctx,
            ComplianceManifestIngestIn(
                repo_slug=repo.slug, manifest={**signed_man, "hmac_sha256": "0" * 64}
            ),
        )
    rej_sess.commit.assert_awaited_once()

    ci_out = await ingest_ci_gate(
        _fake_session([_scalar_res(repo), _scalar_res(None), _scalar_res(None)]),
        ctx,
        CiGateIngestIn(
            repo_slug=repo.slug,
            ci_gate={
                "schema_version": "1.0.0",
                "provider": "gitlab",
                "tier": "enterprise",
                "lang": "en",
                "estimated_savings_pct": 40.0,
                "verdict": "PASS",
                "exit_code": 0,
                "coverage": {"line_pct": 98.0},
                "tests": {"total": 10},
            },
        ),
    )
    assert ci_out.provider == "gitlab"

    # Detail maps active suppression aging, CI gate runs, and compliance manifests
    now = datetime.now(UTC)
    sup_row = SarifFinding(
        id=uuid.uuid4(),
        tenant_id=auditor_auth.tenant_id,
        repository_id=repo_id,
        fingerprint="a" * 64,
        rule_id="INFO-01",
        severity="low",
        artifact_uri="src/a.py",
        start_line=1,
        is_suppressed=True,
        suppression_justification="ADR",
        status="SUPPRESSED",
        occurrences=2,
        first_seen_at=now - timedelta(days=3),
        last_seen_at=now,
        suppression_first_seen_at=now - timedelta(days=3),
    )
    ci_row = CiGateRun(
        id=uuid.uuid4(),
        tenant_id=auditor_auth.tenant_id,
        repository_id=repo_id,
        schema_version="1.0.0",
        provider="gitlab",
        tier="enterprise",
        lang="en",
        verdict="PASS",
        exit_code=0,
        skipped_gates=0,
        summary_metadata={},
        idempotency_key="idem-ci-1",
        created_at=now,
    )
    cm_row = ComplianceManifest(
        id=uuid.uuid4(),
        tenant_id=auditor_auth.tenant_id,
        repository_id=repo_id,
        schema_version=1,
        bundle_version="0.2.0",
        generated_at_utc=now,
        commit_sha="a" * 40,
        verdict="APTO PARA MERGE",
        signature_status="VERIFIED_HMAC",
        manifest_sha256="f" * 64,
        hmac_sha256="e" * 64,
        files_count=2,
        resolved_counts={},
        idempotency_key="idem-cm-1",
        created_at=now,
    )
    detail = await get_repository_detail(
        _fake_session(
            [
                _mappings_first(_sample_posture_row(1)),
                _scalars_res([]),
                _scalars_res([]),
                _scalars_res([sup_row]),
                _scalars_res([ci_row]),
                _scalars_res([cm_row]),
            ]
        ),
        auditor_auth,
        repo_id,
        "3.20.1",
    )
    assert len(detail.suppression_aging) == 1
    assert detail.suppression_aging[0].age_days >= 3
    assert len(detail.ci_gate_runs) == 1
    assert len(detail.compliance_manifests) == 1


async def test_req_004_token_revocation_and_over_100_repos_dashboard(
    owner_auth: AuthContext, auditor_auth: AuthContext
) -> None:  # REQ-004
    tok = ApiToken(
        id=uuid.uuid4(),
        tenant_id=owner_auth.tenant_id,
        token_hash="a" * 64,
        token_prefix="fake-tok",
        role="ingestor",
        label="ci-ingestor",
        revoked_at=None,
        expires_at=None,
        created_at=datetime.now(UTC),
    )
    revoked = await revoke_api_token(
        _fake_session([_scalar_res(tok), _scalar_res(None), _scalar_res(None)]),
        owner_auth,
        tok.id,
        "rotated",
    )
    assert revoked.revoked is True
    assert tok.revoked_at is not None

    with pytest.raises(AuthorizationError):
        await revoke_api_token(_fake_session([]), auditor_auth, tok.id)
    with pytest.raises(ResourceNotFoundError):
        await revoke_api_token(
            _fake_session([_scalar_res(None)]), owner_auth, uuid.uuid4()
        )

    # 125 repositories must NOT be truncated at 100 in KPIs, JSON, or CSV
    rows_125 = [_sample_posture_row(i) for i in range(125)]
    summary = await build_dashboard_summary(
        _fake_session([_mappings_all(rows_125)]), auditor_auth, "3.20.1"
    )
    assert summary.total_repositories == 125

    exp_json = await build_compliance_json(
        _fake_session(
            [_mappings_all(rows_125), _mappings_all(rows_125), _scalars_res([])]
        ),
        auditor_auth,
        "3.20.1",
    )
    assert len(exp_json["repositories"]) == 125

    exp_csv = await build_compliance_csv(
        _fake_session([_mappings_all(rows_125)]), auditor_auth, "3.20.1"
    )
    assert len(exp_csv.strip().splitlines()) == 126
    assert "latest_ci_gate_verdict" in exp_csv.splitlines()[0]


async def test_req_005_rate_limits_strict_json_and_prod_secrets() -> None:  # REQ-005
    assert _decode_int(None) == 0
    assert _decode_int(b"7") == 7
    assert _decode_int("invalid") == 0

    cache = InMemoryCache()
    settings = Settings(
        APP_ENV="development",
        HUB_RATE_LIMIT_AUTH_FAIL_MAX=2,
        HUB_RATE_LIMIT_INGEST_MAX=1,
    )
    await check_auth_failure_limit(cache, "10.0.0.1", settings)
    await record_auth_failure(cache, "10.0.0.1", settings)
    await record_auth_failure(cache, "10.0.0.1", settings)
    with pytest.raises(RateLimitExceededError):
        await check_auth_failure_limit(cache, "10.0.0.1", settings)
    with pytest.raises(RateLimitExceededError):
        await record_auth_failure(cache, "10.0.0.1", settings)

    tid = uuid.uuid4()
    await enforce_ingest_rate_limit(cache, tid, settings)
    with pytest.raises(RateLimitExceededError):
        await enforce_ingest_rate_limit(cache, tid, settings)

    # Duplicate JSON key detection
    assert loads_strict_json('{"ok": 1}') == {"ok": 1}
    with pytest.raises(DuplicateJsonKeyError):
        loads_strict_json('{"a": 1, "a": 2}')

    # APP_ENV=production fail-closed checks
    with pytest.raises(ValueError, match="HUB_VAULT_KEY"):
        validate_production_secrets(Settings(APP_ENV="production", HUB_VAULT_KEY=""))
    with pytest.raises(ValueError, match="PostgreSQL"):
        validate_production_secrets(
            Settings(
                APP_ENV="production",
                HUB_VAULT_KEY=make_vault_key_b64("p"),
                DATABASE_URL="postgresql+asyncpg://app_runtime_user:app_password@postgres:5432/qa_hub_db",
                MIGRATION_DATABASE_URL="",
                POSTGRES_PASSWORD="",
            )
        )
    with patch.dict(
        os.environ,
        {"POSTGRES_PASSWORD": "placeholder_migrator_password_change_me"},
        clear=False,
    ):
        with pytest.raises(ValueError, match="PostgreSQL"):
            validate_production_secrets(
                Settings(
                    APP_ENV="production",
                    HUB_VAULT_KEY=make_vault_key_b64("p"),
                    DATABASE_URL="postgresql+asyncpg://app_runtime_user:real_strong_secret@postgres:5432/qa_hub_db",
                    MIGRATION_DATABASE_URL="",
                )
            )


def _make_http_app(role: str, *, rate_limit_max: int = 2) -> Any:
    tid = uuid.uuid4()
    auth_row = {
        "token_id": uuid.uuid4(),
        "tenant_id": tid,
        "tenant_slug": "tecno-alpha",
        "tenant_name": "Tecno Alpha",
        "tenant_active": True,
        "role": role,
        "label": f"alpha-{role}",
        "revoked_at": None,
        "expires_at": None,
    }

    @asynccontextmanager
    async def _factory() -> Any:
        sess = MagicMock()
        sess.sync_session = MagicMock()
        sess.sync_session.info = {}
        sess.flush = AsyncMock()
        sess.commit = AsyncMock()
        sess.rollback = AsyncMock()

        def _dispatch(stmt: Any, _params: Any = None) -> MagicMock:
            res = MagicMock()
            if "resolve_api_token" in str(stmt):
                res.mappings.return_value.first.return_value = auth_row
            else:
                res.scalar_one_or_none.return_value = None
            return res

        sess.execute = AsyncMock(side_effect=_dispatch)
        yield sess

    settings = Settings(
        APP_ENV="development",
        HUB_VAULT_KEY=make_vault_key_b64("h"),
        HUB_RATE_LIMIT_AUTH_FAIL_MAX=rate_limit_max,
        HUB_RATE_LIMIT_INGEST_MAX=rate_limit_max,
    )
    return create_app(
        AppOverrides(
            settings=settings,
            session_factory=_factory,
            cache=InMemoryCache(),
            vault=VaultService.from_settings(settings),
        )
    )


async def test_req_004_http_governance_routes_and_metrics() -> None:
    """Verify REQ-004, REQ-005, REQ-006, REQ-008, REQ-009 HTTP contracts."""
    app = _make_http_app("owner", rate_limit_max=5)
    hdr = {
        "Authorization": "Bearer fake-owner-token-12345678",
        "Idempotency-Key": "idem-v030-00001",
    }
    repo_id = uuid.uuid4()
    tok_id = uuid.uuid4()
    now = datetime.now(UTC)

    async with app.router.lifespan_context(app):
        async with AsyncClient(
            transport=ASGITransport(app=app), base_url="http://test"
        ) as client:
            # /metrics isolated: unauth -> 401, owner -> 200
            assert (await client.get("/metrics")).status_code == 401
            assert (await client.get("/metrics", headers=hdr)).status_code == 200

            # Duplicate JSON key middleware -> 422
            dup_res = await client.post(
                "/api/v1/ingest/metadata",
                headers={**hdr, "Content-Type": "application/json"},
                content=b'{"repo_slug":"a/b","repo_slug":"a/c","metadata":{}}',
            )
            assert dup_res.status_code == 422

            with patch(
                "qa_hub.api.ingest_governance.ingest_metadata",
                new=AsyncMock(
                    return_value=MetadataIngestOut(
                        repository_id=repo_id,
                        repo_slug="org/repo",
                        declared_tier="enterprise",
                        qa11x_version="3.20.1",
                        stacks=["fastapi"],
                        updated_at_utc=now,
                    )
                ),
            ):
                r_meta = await client.post(
                    "/api/v1/ingest/metadata",
                    headers={**hdr, "Idempotency-Key": "idem-meta-00001"},
                    json={"repo_slug": "org/repo", "metadata": {"schemaVersion": 3}},
                )
                assert r_meta.status_code == 201

            with patch(
                "qa_hub.api.ingest_governance.ingest_compliance_manifest",
                new=AsyncMock(
                    return_value=ComplianceManifestIngestOut(
                        id=uuid.uuid4(),
                        repository_id=repo_id,
                        repo_slug="org/repo",
                        bundle_version="0.2.0",
                        verdict="APTO PARA MERGE",
                        signature_status="VERIFIED_SHA256_ONLY",
                        manifest_sha256="a" * 64,
                        files_count=1,
                        resolved_counts={},
                        ingested_at_utc=now,
                    )
                ),
            ):
                r_comp = await client.post(
                    "/api/v1/ingest/compliance-manifest",
                    headers={**hdr, "Idempotency-Key": "idem-comp-00001"},
                    json={"repo_slug": "org/repo", "manifest": {}},
                )
                assert r_comp.status_code == 201

            with patch(
                "qa_hub.api.ingest_governance.ingest_ci_gate",
                new=AsyncMock(
                    return_value=CiGateIngestOut(
                        id=uuid.uuid4(),
                        repository_id=repo_id,
                        repo_slug="org/repo",
                        provider="gitlab",
                        tier="enterprise",
                        verdict="PASS",
                        exit_code=0,
                        skipped_gates=0,
                        ingested_at_utc=now,
                    )
                ),
            ):
                r_ci = await client.post(
                    "/api/v1/ingest/ci-gate",
                    headers={**hdr, "Idempotency-Key": "idem-cigate-0001"},
                    json={"repo_slug": "org/repo", "ci_gate": {}},
                )
                assert r_ci.status_code == 201

            with patch(
                "qa_hub.api.tokens.revoke_api_token",
                new=AsyncMock(
                    return_value=TokenRevokeOut(
                        token_id=tok_id,
                        token_prefix="fake-tok",
                        role="ingestor",
                        label="ci",
                        revoked=True,
                        revoked_at_utc=now,
                    )
                ),
            ):
                r_rev = await client.post(
                    f"/api/v1/tokens/{tok_id}/revoke",
                    headers={**hdr, "Idempotency-Key": "idem-revoke-0001"},
                    json={"reason": "rotation"},
                )
                assert r_rev.status_code == 200

    # Non-owner gets 403 on /metrics, and exceeding auth fail limit yields 429 + Retry-After
    aud_app = _make_http_app("auditor", rate_limit_max=1)
    async with aud_app.router.lifespan_context(aud_app):
        async with AsyncClient(
            transport=ASGITransport(app=aud_app), base_url="http://test"
        ) as client:
            assert (
                await client.get(
                    "/metrics",
                    headers={"Authorization": "Bearer fake-auditor-token-1234"},
                )
            ).status_code == 403
            assert (await client.get("/api/v1/repositories")).status_code == 401
            r_429 = await client.get("/api/v1/repositories")
            assert r_429.status_code == 429
            assert "Retry-After" in r_429.headers


async def test_req_005_strict_json_middleware_prod_and_invalid() -> None:
    """Verify REQ-005 strict JSON duplicate-key rejection in production."""
    settings = Settings(
        APP_ENV="production",
        DATABASE_URL="postgresql+asyncpg://app_runtime_user:strong_prod_test_cred@postgres:5432/qa_hub_db",
        MIGRATION_DATABASE_URL="",
        POSTGRES_PASSWORD="",
        HUB_VAULT_KEY=make_vault_key_b64("p"),
    )

    @asynccontextmanager
    async def _noop_factory() -> Any:
        yield _fake_session([])

    app = create_app(
        AppOverrides(
            settings=settings,
            session_factory=_noop_factory,
            cache=InMemoryCache(),
            vault=VaultService.from_settings(settings),
        )
    )
    async with app.router.lifespan_context(app):
        async with AsyncClient(
            transport=ASGITransport(app=app), base_url="http://test"
        ) as client:
            r_dup = await client.post(
                "/api/v1/ingest/metadata",
                headers={"Content-Type": "application/json"},
                content=b'{"a":1,"a":2}',
            )
            assert r_dup.status_code == 422
            assert r_dup.json() == {"detail": "Invalid request payload"}

            r_bad_json = await client.post(
                "/api/v1/ingest/metadata",
                headers={"Content-Type": "application/json"},
                content=b"{not-valid-json",
            )
            assert r_bad_json.status_code in (400, 401, 422)

            r_empty = await client.post(
                "/api/v1/ingest/metadata",
                headers={"Content-Type": "application/json"},
                content=b"",
            )
            assert r_empty.status_code in (400, 401, 422)


async def test_h04_proxy_forwarded_rate_limit_isolation_and_spoof_guard() -> None:
    """H-04: Per-client-IP 429 isolation behind trusted Nginx CIDR & anti-spoofing."""
    settings = Settings(
        APP_ENV="development",
        HUB_FORWARDED_ALLOW_IPS="172.16.0.0/12, 10.0.0.0/8, 127.0.0.1, *, bad-cidr",
    )

    def _mock_req(peer: str | None, xff: str = "") -> MagicMock:
        req = MagicMock()
        req.client = MagicMock(host=peer) if peer is not None else None
        req.headers = {"x-forwarded-for": xff} if xff else {}
        return req

    assert _resolve_client_id(_mock_req(None), settings) == "unknown"
    assert _resolve_client_id(_mock_req("172.18.0.5"), settings) == "172.18.0.5"
    assert (
        _resolve_client_id(_mock_req("172.18.0.5", "198.51.100.10"), settings)
        == "198.51.100.10"
    )
    assert (
        _resolve_client_id(
            _mock_req("172.18.0.5", "203.0.113.1, 198.51.100.10"), settings
        )
        == "198.51.100.10"
    )
    assert (
        _resolve_client_id(_mock_req("172.18.0.5", "10.0.1.9, 172.18.0.2"), settings)
        == "10.0.1.9"
    )
    assert (
        _resolve_client_id(_mock_req("172.18.0.5", "not-an-ip, ::zzz"), settings)
        == "172.18.0.5"
    )
    assert (
        _resolve_client_id(_mock_req("203.0.113.77", "198.51.100.99"), settings)
        == "203.0.113.77"
    )

    with pytest.raises(ValueError, match="HUB_FORWARDED_ALLOW_IPS"):
        validate_production_secrets(
            Settings(
                APP_ENV="production",
                HUB_VAULT_KEY=make_vault_key_b64("w"),
                DATABASE_URL="postgresql+asyncpg://app_runtime_user:real_strong_secret@postgres:5432/qa_hub_db",
                MIGRATION_DATABASE_URL="",
                POSTGRES_PASSWORD="",
                HUB_FORWARDED_ALLOW_IPS="*",
            )
        )

    app = _make_http_app("auditor", rate_limit_max=2)
    async with app.router.lifespan_context(app):
        async with AsyncClient(
            transport=ASGITransport(app=app, client=("172.18.0.10", 8080)),
            base_url="http://test",
        ) as proxy_client:
            hdr_a = {"X-Forwarded-For": "198.51.100.10"}
            hdr_b = {"X-Forwarded-For": "198.51.100.20"}
            assert (
                await proxy_client.get("/api/v1/repositories", headers=hdr_a)
            ).status_code == 401
            assert (
                await proxy_client.get("/api/v1/repositories", headers=hdr_a)
            ).status_code == 401
            r_blocked = await proxy_client.get("/api/v1/repositories", headers=hdr_a)
            assert r_blocked.status_code == 429
            assert "Retry-After" in r_blocked.headers

            # Spoofing an earlier IP in X-Forwarded-For must NOT bypass IP A's 429
            r_spoof = await proxy_client.get(
                "/api/v1/repositories",
                headers={"X-Forwarded-For": "203.0.113.5, 198.51.100.10"},
            )
            assert r_spoof.status_code == 429

            # Distinct client IP B behind the same Nginx proxy is NOT blocked
            with patch(
                "qa_hub.api.repositories.list_repositories",
                new=AsyncMock(return_value=[]),
            ):
                r_ip_b_auth = await proxy_client.get(
                    "/api/v1/repositories",
                    headers={
                        **hdr_b,
                        "Authorization": "Bearer fake-auditor-token-1234",
                    },
                )
            assert r_ip_b_auth.status_code == 200
            r_ip_b_unauth = await proxy_client.get(
                "/api/v1/repositories", headers=hdr_b
            )
            assert r_ip_b_unauth.status_code == 401

        # Untrusted direct peer cannot spoof X-Forwarded-For to dodge 429
        async with AsyncClient(
            transport=ASGITransport(app=app, client=("203.0.113.88", 443)),
            base_url="http://test",
        ) as direct_client:
            assert (
                await direct_client.get(
                    "/api/v1/repositories",
                    headers={"X-Forwarded-For": "198.51.100.31"},
                )
            ).status_code == 401
            assert (
                await direct_client.get(
                    "/api/v1/repositories",
                    headers={"X-Forwarded-For": "198.51.100.32"},
                )
            ).status_code == 401
            r_direct_429 = await direct_client.get(
                "/api/v1/repositories",
                headers={"X-Forwarded-For": "198.51.100.33"},
            )
            assert r_direct_429.status_code == 429
