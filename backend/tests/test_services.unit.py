# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Hermetic unit tests for services, session hooks, idempotency, WORM, and exports."""

from __future__ import annotations

import hashlib
import hmac
import json
import uuid
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest
from conftest import InMemoryCache, build_signed_attestation

from qa_hub.db.models import (
    Attestation,
    AuditLogWorm,
    IdempotencyRecord,
    Repository,
    SarifReport,
)
from qa_hub.db.session import (
    _clear_tx_worm_cache,
    _reapply_rls_on_after_begin,
    apply_rls_tenant_context,
    create_engine_and_sessionmaker,
)
from qa_hub.domain.attestation import SignatureStatus
from qa_hub.domain.fleet_lock import FleetLockValidationError
from qa_hub.schemas.ingest import AttestationIngestIn, FleetLockIngestIn, SarifIngestIn
from qa_hub.schemas.repository import RepositoryCreate
from qa_hub.security.rbac import AuthContext, AuthorizationError, Role
from qa_hub.security.vault import VaultService
from qa_hub.services.audit_service import (
    GENESIS_HASH,
    AuditWriteInput,
    _format_utc,
    _hash_payload_from_values,
    compute_worm_entry_hash,
    list_audit_entries,
    verify_audit_chain,
    write_worm_audit,
)
from qa_hub.services.auth_service import AuthenticationError, authenticate_bearer_token
from qa_hub.services.dashboard_service import (
    build_compliance_csv,
    build_compliance_json,
    build_dashboard_summary,
)
from qa_hub.services.idempotency import (
    IdempotencyConflictError,
    IdempotencyGuard,
    IdempotencyKeyError,
    IdempotencyOutcome,
    IdempotencyScope,
    compute_request_hash,
    validate_idempotency_key,
)
from qa_hub.services.ingest_service import (
    AttestationRejectedError,
    IngestContext,
    ingest_attestation,
    ingest_fleet_lock,
    ingest_sarif,
)
from qa_hub.services.repo_service import (
    DuplicateResourceError,
    HmacRotateCommand,
    RepoListFilters,
    ResourceNotFoundError,
    create_repository,
    get_repository_detail,
    list_repositories,
    rotate_repository_hmac_key,
)


def _make_fake_session(results: list[Any]) -> MagicMock:
    queue = list(results)
    session = MagicMock()
    session.sync_session = MagicMock()
    session.sync_session.info = {}
    session.added = []
    session.add = MagicMock(side_effect=lambda obj: session.added.append(obj))
    session.flush = AsyncMock()
    session.commit = AsyncMock()
    session.rollback = AsyncMock()

    async def _exec(_stmt: Any, _params: Any = None) -> Any:
        return queue.pop(0) if queue else _scalar_result(None)

    session.execute = AsyncMock(side_effect=_exec)
    return session


def _scalar_result(value: Any) -> MagicMock:
    res = MagicMock()
    res.scalar_one_or_none.return_value = value
    return res


def _scalars_result(values: list[Any]) -> MagicMock:
    res = MagicMock()
    res.scalars.return_value.all.return_value = values
    return res


def _mappings_first(value: dict[str, Any] | None) -> MagicMock:
    res = MagicMock()
    res.mappings.return_value.first.return_value = value
    return res


def _mappings_all(values: list[dict[str, Any]]) -> MagicMock:
    res = MagicMock()
    res.mappings.return_value.all.return_value = values
    return res


async def test_rls_session_hooks_and_engine_factory() -> None:
    session = _make_fake_session([_scalar_result(None)])
    tid = uuid.uuid4()
    await apply_rls_tenant_context(session, tid)
    assert session.sync_session.info["tenant_id"] == str(tid)

    conn = MagicMock()
    sync_sess = MagicMock()
    sync_sess.info = {"tenant_id": str(tid), "_in_tx_worm_hashes": {"x": "y"}}
    _reapply_rls_on_after_begin(sync_sess, MagicMock(), conn)
    conn.execute.assert_called_once()

    sync_sess_empty = MagicMock()
    sync_sess_empty.info = {}
    conn_empty = MagicMock()
    _reapply_rls_on_after_begin(sync_sess_empty, MagicMock(), conn_empty)
    conn_empty.execute.assert_not_called()

    tx_top = SimpleNamespace(parent=None)
    _clear_tx_worm_cache(sync_sess, tx_top)  # type: ignore[arg-type]
    assert "_in_tx_worm_hashes" not in sync_sess.info

    tx_nested = SimpleNamespace(parent=object())
    sync_sess.info["_in_tx_worm_hashes"] = {"a": "b"}
    _clear_tx_worm_cache(sync_sess, tx_nested)  # type: ignore[arg-type]
    assert "_in_tx_worm_hashes" in sync_sess.info

    engine, _factory = create_engine_and_sessionmaker(
        "postgresql+asyncpg://app_runtime_user:fake@localhost:5432/qa_hub_db"
    )
    await engine.dispose()


async def test_auth_service_nominal_and_degraded_cases() -> None:
    tid = uuid.uuid4()
    tok_id = uuid.uuid4()
    valid_row = {
        "token_id": tok_id,
        "tenant_id": tid,
        "tenant_slug": "acme",
        "tenant_name": "Acme Corp",
        "tenant_active": True,
        "role": "owner",
        "label": "acme-owner",
        "revoked_at": None,
        "expires_at": datetime.now(UTC) + timedelta(hours=1),
    }
    sess_ok = _make_fake_session([_mappings_first(valid_row), _scalar_result(None)])
    auth = await authenticate_bearer_token(sess_ok, "fake-owner-token-12345678")
    assert auth.tenant_id == tid
    assert auth.role == Role.OWNER

    with pytest.raises(AuthenticationError, match="Invalid API token"):
        await authenticate_bearer_token(_make_fake_session([]), "short")

    sess_missing = _make_fake_session([_mappings_first(None)])
    with pytest.raises(AuthenticationError, match="Invalid or inactive"):
        await authenticate_bearer_token(sess_missing, "fake-missing-token-12345")

    revoked_row = {**valid_row, "revoked_at": datetime.now(UTC)}
    with pytest.raises(AuthenticationError, match="revoked"):
        await authenticate_bearer_token(
            _make_fake_session([_mappings_first(revoked_row)]),
            "fake-revoked-token-12345",
        )

    expired_row = {**valid_row, "expires_at": datetime(2020, 1, 1, tzinfo=UTC)}
    with pytest.raises(AuthenticationError, match="expired"):
        await authenticate_bearer_token(
            _make_fake_session([_mappings_first(expired_row)]),
            "fake-expired-token-12345",
        )


async def test_worm_audit_write_list_and_verify_chain(owner_auth: AuthContext) -> None:
    # Strict Decimal JSONB guard (no default=str)
    with pytest.raises(TypeError):
        compute_worm_entry_hash({"pct": Decimal("95.00")})

    sess = _make_fake_session([_scalar_result(None), _scalar_result(None)])
    row1 = await write_worm_audit(
        sess,
        owner_auth,
        AuditWriteInput(
            resource_name="org/repo-a",
            action="repository.create",
            outcome="ALLOWED",
            details={"tier": "enterprise"},
        ),
    )
    row1.seq_num = 1
    assert row1.prev_hash == GENESIS_HASH

    # Second write inside same tx reads cached _in_tx_worm_hashes
    sess.execute = AsyncMock(return_value=_scalar_result(None))
    row2 = await write_worm_audit(
        sess,
        owner_auth,
        AuditWriteInput(
            resource_name="org/repo-a",
            action="attestation.ingest",
            outcome="ACCEPTED",
            details={"verdict": "APTO PARA MERGE"},
        ),
    )
    row2.seq_num = 2
    assert row2.prev_hash == row1.entry_hash

    # Reject raw UUID v4 in actor_name or resource_name
    bad_actor = AuthContext(
        token_id=owner_auth.token_id,
        tenant_id=owner_auth.tenant_id,
        tenant_slug=owner_auth.tenant_slug,
        tenant_name=owner_auth.tenant_name,
        role=Role.OWNER,
        actor_name=str(uuid.uuid4()),
    )
    with pytest.raises(ValueError, match="actor_name"):
        await write_worm_audit(
            sess,
            bad_actor,
            AuditWriteInput("org/repo", "a", "OK", {}),
        )
    with pytest.raises(ValueError, match="resource_name"):
        await write_worm_audit(
            sess,
            owner_auth,
            AuditWriteInput(str(uuid.uuid4()), "a", "OK", {}),
        )

    # List & verify valid chain
    list_sess = _make_fake_session([_scalars_result([row2, row1])])
    entries = await list_audit_entries(list_sess, owner_auth)
    assert len(entries) == 2

    verify_ok = await verify_audit_chain(
        _make_fake_session([_scalars_result([row1, row2])]), owner_auth
    )
    assert verify_ok.valid is True
    assert verify_ok.checked_entries == 2

    # Detect tampered details
    tampered = AuditLogWorm(
        id=row2.id,
        seq_num=2,
        tenant_id=row2.tenant_id,
        actor_name=row2.actor_name,
        actor_role=row2.actor_role,
        resource_name=row2.resource_name,
        action=row2.action,
        outcome="TAMPERED",
        details=row2.details,
        prev_hash=row2.prev_hash,
        entry_hash=row2.entry_hash,
        created_at=row2.created_at,
    )
    verify_bad_hash = await verify_audit_chain(
        _make_fake_session([_scalars_result([row1, tampered])]), owner_auth
    )
    assert verify_bad_hash.valid is False
    assert verify_bad_hash.broken_seq_num == 2

    # Detect broken prev_hash link
    broken_prev = AuditLogWorm(
        id=row2.id,
        seq_num=2,
        tenant_id=row2.tenant_id,
        actor_name=row2.actor_name,
        actor_role=row2.actor_role,
        resource_name=row2.resource_name,
        action=row2.action,
        outcome=row2.outcome,
        details=row2.details,
        prev_hash="f" * 64,
        entry_hash=row2.entry_hash,
        created_at=row2.created_at,
    )
    verify_bad_prev = await verify_audit_chain(
        _make_fake_session([_scalars_result([row1, broken_prev])]), owner_auth
    )
    assert verify_bad_prev.valid is False
    assert "prev_hash" in (verify_bad_prev.reason or "")
    assert _format_utc(datetime(2026, 12, 13, 12, 0, 0)).endswith("Z")
    assert _hash_payload_from_values(
        row1.id,
        row1.tenant_id,
        {
            "actor_name": "a",
            "actor_role": "owner",
            "resource_name": "r",
            "action": "x",
            "outcome": "OK",
            "details": {},
            "prev_hash": GENESIS_HASH,
            "created_at": "2026-12-13T12:00:00.000000Z",
        },
    )["id"] == str(row1.id)


async def test_idempotency_guard_replay_conflict_and_lock() -> None:
    assert validate_idempotency_key("idem-key-12345678") == "idem-key-12345678"
    with pytest.raises(IdempotencyKeyError):
        validate_idempotency_key(None)
    with pytest.raises(IdempotencyKeyError):
        validate_idempotency_key("bad key")

    cache = InMemoryCache()
    guard = IdempotencyGuard(cache)
    scope = IdempotencyScope(
        tenant_id=uuid.uuid4(),
        endpoint="POST:/api/v1/repositories",
        key="idem-key-00000001",
        request_hash=compute_request_hash({"slug": "org/a"}),
    )
    sess = _make_fake_session([_scalar_result(None)])
    first = await guard.begin(sess, scope)
    assert first.replayed is False

    # Concurrent lock fails with 409
    with pytest.raises(IdempotencyConflictError, match="Concurrent"):
        await guard.begin(_make_fake_session([_scalar_result(None)]), scope)

    await guard.commit_result(
        sess, scope, IdempotencyOutcome(status_code=201, response_body={"ok": True})
    )

    # Cached replay hits KeyDB
    replayed = await guard.begin(_make_fake_session([]), scope)
    assert replayed.replayed is True
    assert replayed.status_code == 200
    assert replayed.response_body == {"ok": True}

    # Different payload with same key triggers 409 conflict
    diff_scope = IdempotencyScope(
        tenant_id=scope.tenant_id,
        endpoint=scope.endpoint,
        key=scope.key,
        request_hash=compute_request_hash({"slug": "org/b"}),
    )
    with pytest.raises(IdempotencyConflictError, match="different request payload"):
        await guard.begin(_make_fake_session([]), diff_scope)

    # PG fallback when KeyDB cache is cold
    cold_cache = InMemoryCache()
    cold_guard = IdempotencyGuard(cold_cache)
    pg_rec = IdempotencyRecord(
        id=uuid.uuid4(),
        tenant_id=scope.tenant_id,
        endpoint=scope.endpoint,
        idempotency_key=scope.key,
        request_hash=scope.request_hash,
        status_code=201,
        response_body={"from_pg": True},
        created_at=datetime.now(UTC),
    )
    pg_replay = await cold_guard.begin(
        _make_fake_session([_scalar_result(pg_rec)]), scope
    )
    assert pg_replay.replayed is True
    assert pg_replay.response_body == {"from_pg": True}

    await cold_guard.release_lock(scope)


async def test_repo_ingest_and_dashboard_services_trimodal(
    owner_auth: AuthContext,
    auditor_auth: AuthContext,
    ingestor_auth: AuthContext,
    vault_service: VaultService,
) -> None:
    # Create repo with HMAC key
    sess = _make_fake_session(
        [_scalar_result(None), _scalar_result(None), _scalar_result(None)]
    )
    created = await create_repository(
        sess,
        owner_auth,
        RepositoryCreate(
            slug="tecno-consultores/qa-11x-hub",
            display_name="QA-11X Hub",
            declared_tier="enterprise",
            qa11x_version="3.20.0",
            hmac_key="fake-initial-hmac-key-1234",
        ),
        vault_service,
    )
    assert created.hmac_configured is True

    # Duplicate slug rejected
    with pytest.raises(DuplicateResourceError):
        await create_repository(
            _make_fake_session([_scalar_result(uuid.uuid4())]),
            owner_auth,
            RepositoryCreate(slug="tecno-consultores/qa-11x-hub", display_name="Dup"),
            vault_service,
        )

    # Rotate HMAC key & not found
    repo_obj: Repository = sess.added[0]
    rot_sess = _make_fake_session(
        [_scalar_result(repo_obj), _scalar_result(None), _scalar_result(None)]
    )
    rotated = await rotate_repository_hmac_key(
        rot_sess,
        owner_auth,
        HmacRotateCommand(
            repo_id=repo_obj.id,
            raw_hmac_key="fake-rotated-hmac-key-9999",
            vault=vault_service,
        ),
    )
    assert rotated.key_id == "v1"

    with pytest.raises(ResourceNotFoundError):
        await rotate_repository_hmac_key(
            _make_fake_session([_scalar_result(None)]),
            owner_auth,
            HmacRotateCommand(
                uuid.uuid4(), "fake-rotated-hmac-key-9999", vault_service
            ),
        )

    # List repositories with filters & detail
    posture_row = {
        "repository_id": repo_obj.id,
        "tenant_id": owner_auth.tenant_id,
        "slug": repo_obj.slug,
        "display_name": "=FORMULA_TEST",
        "declared_tier": "enterprise",
        "qa11x_version": "3.19.0",
        "hmac_configured": True,
        "fleet_lock_sha256": "a" * 64,
        "fleet_version": "3.20.0",
        "fleet_drift_count": 1,
        "latest_verdict": "APTO PARA MERGE",
        "latest_risk_level": "BAJO",
        "latest_signature_status": "VERIFIED_HMAC",
        "latest_line_coverage_pct": Decimal("98.50"),
        "latest_branch_coverage_pct": Decimal("96.00"),
        "latest_attestation_at": datetime.now(UTC),
        "latest_git_head_sha": "a" * 40,
        "latest_sarif_critical": 1,
        "latest_sarif_high": 2,
        "latest_sarif_medium": 3,
        "latest_sarif_low": 0,
        "latest_suppression_count": 1,
    }
    listed = await list_repositories(
        _make_fake_session([_mappings_all([posture_row])]),
        auditor_auth,
        "3.20.0",
        RepoListFilters(
            tier="enterprise", verdict="APTO PARA MERGE", risk_level="BAJO"
        ),
    )
    assert len(listed) == 1
    assert listed[0].version_drift is True

    # Filtered out
    empty_filtered = await list_repositories(
        _make_fake_session([_mappings_all([posture_row])]),
        auditor_auth,
        "3.20.0",
        RepoListFilters(tier="starter"),
    )
    assert empty_filtered == []

    # Detail not found & nominal
    with pytest.raises(ResourceNotFoundError):
        await get_repository_detail(
            _make_fake_session([_mappings_first(None)]),
            auditor_auth,
            uuid.uuid4(),
            "3.20.0",
        )

    att_entity = Attestation(
        id=uuid.uuid4(),
        tenant_id=owner_auth.tenant_id,
        repository_id=repo_obj.id,
        schema_version=1,
        signature_status="VERIFIED_HMAC",
        generated_at_utc=datetime.now(UTC),
        git_head_sha="a" * 40,
        git_tree_sha="b" * 40,
        worktree_clean=True,
        manifest_sha256="c" * 64,
        attestation_sha256="d" * 64,
        hmac_sha256="e" * 64,
        verdict="APTO PARA MERGE",
        risk_level="BAJO",
        release_gate_decision="GO",
        release_gate_scope="full",
        diff_coverage_status="PASS",
        line_coverage_pct=Decimal("98.50"),
        branch_coverage_pct=Decimal("96.00"),
        breaker_blocked=False,
        breaker_max_streak=0,
        breaker_total_oscillations=0,
        changed_files_count=1,
        ast_dependents_count=1,
        qa_evidence_stages=["lint", "unit"],
        blocking_reasons=[],
        idempotency_key="idem-12345678",
        created_at=datetime.now(UTC),
    )
    sarif_entity = SarifReport(
        id=uuid.uuid4(),
        tenant_id=owner_auth.tenant_id,
        repository_id=repo_obj.id,
        tool_name="qa-11x",
        sarif_version="2.1.0",
        critical_count=0,
        high_count=1,
        medium_count=0,
        low_count=0,
        suppression_count=0,
        rules_summary=[],
        idempotency_key="idem-sarif-01",
        created_at=datetime.now(UTC),
    )
    detail = await get_repository_detail(
        _make_fake_session(
            [
                _mappings_first(posture_row),
                _scalars_result([att_entity]),
                _scalars_result([sarif_entity]),
                _scalars_result([]),
                _scalars_result([]),
                _scalars_result([]),
            ]
        ),
        auditor_auth,
        repo_obj.id,
        "3.20.1",
    )
    assert detail.repository.slug == repo_obj.slug
    assert len(detail.attestations) == 1
    assert len(detail.sarif_reports) == 1

    # Ingest attestation (valid HMAC, rejected tampered HMAC -> WORM commit)
    ctx = IngestContext(
        auth=ingestor_auth,
        idempotency_key="idem-att-00001",
        vault=vault_service,
        max_sarif_bytes=100_000,
    )
    signed_att = build_signed_attestation(hmac_key="fake-rotated-hmac-key-9999")
    ing_sess = _make_fake_session(
        [_scalar_result(repo_obj), _scalar_result(None), _scalar_result(None)]
    )
    att_out = await ingest_attestation(
        ing_sess,
        ctx,
        AttestationIngestIn(repo_slug=repo_obj.slug, attestation=signed_att),
    )
    assert att_out.signature_status == SignatureStatus.VERIFIED_HMAC.value

    tampered = dict(signed_att)
    tampered["hmac_sha256"] = "0" * 64
    rej_sess = _make_fake_session(
        [_scalar_result(repo_obj), _scalar_result(None), _scalar_result(None)]
    )
    with pytest.raises(AttestationRejectedError) as exc_info:
        await ingest_attestation(
            rej_sess,
            ctx,
            AttestationIngestIn(repo_slug=repo_obj.slug, attestation=tampered),
        )
    assert exc_info.value.status == SignatureStatus.SIGNATURE_MISMATCH
    rej_sess.commit.assert_awaited_once()

    # Ingest SARIF and fleet lock
    sarif_sess = _make_fake_session(
        [
            _scalar_result(repo_obj),
            _scalars_result([]),
            _scalar_result(None),
            _scalar_result(None),
        ]
    )
    sarif_out = await ingest_sarif(
        sarif_sess,
        ctx,
        SarifIngestIn(
            repo_slug=repo_obj.slug,
            sarif={
                "version": "2.1.0",
                "runs": [{"tool": {"driver": {"name": "s"}}, "results": []}],
            },
        ),
    )
    assert sarif_out.tool_name == "s"

    canonical_fleet = {
        "schema_version": "1.0",
        "manifest_sha256": "sha256:" + ("1" * 64),
        "certified_at": "2026-12-16T10:00:00Z",
        "images": [
            {
                "id": "py",
                "group": "qa-11x",
                "repo": "sinfallas/base-python-uv",
                "tag": "3.15",
                "digest": "sha256:" + ("a" * 64),
                "platforms": ["linux/amd64"],
                "certified": True,
            }
        ],
    }
    fleet_bytes = (json.dumps(canonical_fleet, indent=2) + "\n").encode("utf-8")
    fleet_sig = hmac.new(
        b"fake-rotated-hmac-key-9999", fleet_bytes, hashlib.sha256
    ).hexdigest()
    fleet_ctx = IngestContext(
        auth=ingestor_auth,
        idempotency_key="idem-fleet-00001",
        vault=vault_service,
        max_sarif_bytes=100_000,
        fleet_hmac_header=f"hmac-sha256:{fleet_sig}  fleet.lock.json\n",
    )
    fleet_sess = _make_fake_session(
        [_scalar_result(repo_obj), _scalar_result(None), _scalar_result(None)]
    )
    fleet_out = await ingest_fleet_lock(
        fleet_sess,
        fleet_ctx,
        FleetLockIngestIn(repo_slug=repo_obj.slug, fleet_lock=canonical_fleet),
    )
    assert fleet_out.drift_count == 0
    assert fleet_out.hmac_verified is True

    # Missing fleet HMAC sidecar on repo with Vault HMAC key fails closed + WORM commit
    fleet_missing_sess = _make_fake_session(
        [_scalar_result(repo_obj), _scalar_result(None), _scalar_result(None)]
    )
    with pytest.raises(FleetLockValidationError, match="missing required HMAC"):
        await ingest_fleet_lock(
            fleet_missing_sess,
            ctx,
            FleetLockIngestIn(repo_slug=repo_obj.slug, fleet_lock=canonical_fleet),
        )
    fleet_missing_sess.commit.assert_awaited_once()

    # Dashboard summary (Virgin + Nominal) & compliance JSON/CSV exports
    virgin_summary = await build_dashboard_summary(
        _make_fake_session([_mappings_all([])]), auditor_auth, "3.20.0"
    )
    assert virgin_summary.total_repositories == 0
    assert virgin_summary.merge_ready_pct == 0.0

    nom_summary = await build_dashboard_summary(
        _make_fake_session([_mappings_all([posture_row])]), auditor_auth, "3.20.0"
    )
    assert nom_summary.merge_ready_pct == 100.0
    assert nom_summary.version_drift_count == 1
    assert nom_summary.fleet_drift_count == 1

    bundle = await build_compliance_json(
        _make_fake_session(
            [
                _mappings_all([posture_row]),
                _mappings_all([posture_row]),
                _scalars_result([]),
            ]
        ),
        auditor_auth,
        "3.20.0",
    )
    assert json.loads(json.dumps(bundle))["worm_chain"]["valid"] is True

    csv_text = await build_compliance_csv(
        _make_fake_session([_mappings_all([posture_row])]), auditor_auth, "3.20.0"
    )
    assert "'=FORMULA_TEST" in csv_text

    # Ingestor denied dashboard read (service-layer RBAC)
    with pytest.raises(AuthorizationError):
        await build_dashboard_summary(_make_fake_session([]), ingestor_auth, "3.20.0")
