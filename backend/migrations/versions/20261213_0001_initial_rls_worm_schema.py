# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Initial PostgreSQL 17 multi-tenant RLS, WORM hash-chain, and security_invoker views.

Revision ID: 20261213_0001
Revises:
Create Date: 2026-12-13 13:30:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "20261213_0001"
down_revision: str | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TENANT_SCOPED_TABLES: tuple[str, ...] = (
    "api_tokens",
    "repositories",
    "attestations",
    "sarif_reports",
    "idempotency_records",
    "audit_log_worm",
)


def _create_core_tables() -> None:
    op.create_table(
        "tenants",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("slug", sa.String(length=120), nullable=False, unique=True),
        sa.Column("name", sa.String(length=160), nullable=False),
        sa.Column(
            "is_active",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("true"),
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
    )

    op.create_table(
        "api_tokens",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "tenant_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("tenants.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("token_hash", sa.String(length=64), nullable=False, unique=True),
        sa.Column("token_prefix", sa.String(length=16), nullable=False),
        sa.Column("role", sa.String(length=24), nullable=False),
        sa.Column("label", sa.String(length=120), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
    )
    op.create_index("ix_api_tokens_tenant_id", "api_tokens", ["tenant_id"])

    op.create_table(
        "repositories",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "tenant_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("tenants.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("slug", sa.String(length=180), nullable=False),
        sa.Column("display_name", sa.String(length=180), nullable=False),
        sa.Column("declared_tier", sa.String(length=24), nullable=False),
        sa.Column("qa11x_version", sa.String(length=32), nullable=False),
        sa.Column("hmac_key_ciphertext", sa.Text(), nullable=True),
        sa.Column("hmac_key_nonce", sa.String(length=64), nullable=True),
        sa.Column("hmac_key_kid", sa.String(length=32), nullable=True),
        sa.Column("fleet_lock_sha256", sa.String(length=64), nullable=True),
        sa.Column("fleet_version", sa.String(length=32), nullable=True),
        sa.Column(
            "fleet_drift_count",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("0"),
        ),
        sa.Column(
            "fleet_images_snapshot",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=True,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.UniqueConstraint("tenant_id", "slug", name="uq_repositories_tenant_slug"),
    )


def _create_evidence_and_audit_tables() -> None:
    op.create_table(
        "attestations",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "tenant_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("tenants.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "repository_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("repositories.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("schema_version", sa.Integer(), nullable=False),
        sa.Column("signature_status", sa.String(length=32), nullable=False),
        sa.Column("generated_at_utc", sa.DateTime(timezone=True), nullable=False),
        sa.Column("git_head_sha", sa.String(length=64), nullable=False),
        sa.Column("git_tree_sha", sa.String(length=64), nullable=False),
        sa.Column("worktree_clean", sa.Boolean(), nullable=False),
        sa.Column("manifest_sha256", sa.String(length=64), nullable=False),
        sa.Column("attestation_sha256", sa.String(length=64), nullable=False),
        sa.Column("hmac_sha256", sa.String(length=64), nullable=True),
        sa.Column("verdict", sa.String(length=32), nullable=False),
        sa.Column("risk_level", sa.String(length=16), nullable=False),
        sa.Column("release_gate_decision", sa.String(length=32), nullable=False),
        sa.Column("release_gate_scope", sa.String(length=64), nullable=False),
        sa.Column("diff_coverage_status", sa.String(length=32), nullable=False),
        sa.Column("line_coverage_pct", sa.Numeric(6, 2), nullable=False),
        sa.Column("branch_coverage_pct", sa.Numeric(6, 2), nullable=False),
        sa.Column("breaker_blocked", sa.Boolean(), nullable=False),
        sa.Column("breaker_max_streak", sa.Integer(), nullable=False),
        sa.Column("breaker_total_oscillations", sa.Integer(), nullable=False),
        sa.Column("changed_files_count", sa.Integer(), nullable=False),
        sa.Column("ast_dependents_count", sa.Integer(), nullable=False),
        sa.Column(
            "qa_evidence_stages",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
        ),
        sa.Column(
            "blocking_reasons",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
        ),
        sa.Column("idempotency_key", sa.String(length=128), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.UniqueConstraint(
            "tenant_id",
            "idempotency_key",
            name="uq_attestations_tenant_idempotency",
        ),
    )
    op.create_index(
        "ix_attestations_tenant_repo_created",
        "attestations",
        ["tenant_id", "repository_id", "created_at"],
    )

    op.create_table(
        "sarif_reports",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "tenant_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("tenants.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "repository_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("repositories.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("tool_name", sa.String(length=120), nullable=False),
        sa.Column("sarif_version", sa.String(length=16), nullable=False),
        sa.Column(
            "critical_count", sa.Integer(), nullable=False, server_default=sa.text("0")
        ),
        sa.Column(
            "high_count", sa.Integer(), nullable=False, server_default=sa.text("0")
        ),
        sa.Column(
            "medium_count", sa.Integer(), nullable=False, server_default=sa.text("0")
        ),
        sa.Column(
            "low_count", sa.Integer(), nullable=False, server_default=sa.text("0")
        ),
        sa.Column(
            "suppression_count",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("0"),
        ),
        sa.Column(
            "rules_summary",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
        ),
        sa.Column("idempotency_key", sa.String(length=128), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.UniqueConstraint(
            "tenant_id",
            "idempotency_key",
            name="uq_sarif_reports_tenant_idempotency",
        ),
    )
    op.create_index(
        "ix_sarif_reports_tenant_repo_created",
        "sarif_reports",
        ["tenant_id", "repository_id", "created_at"],
    )

    op.create_table(
        "idempotency_records",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "tenant_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("tenants.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("endpoint", sa.String(length=128), nullable=False),
        sa.Column("idempotency_key", sa.String(length=128), nullable=False),
        sa.Column("request_hash", sa.String(length=64), nullable=False),
        sa.Column("status_code", sa.Integer(), nullable=False),
        sa.Column(
            "response_body",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.UniqueConstraint(
            "tenant_id",
            "endpoint",
            "idempotency_key",
            name="uq_idempotency_tenant_ep_key",
        ),
    )

    op.create_table(
        "audit_log_worm",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "seq_num",
            sa.BigInteger(),
            sa.Identity(always=False),
            nullable=False,
        ),
        sa.Column(
            "tenant_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("tenants.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("actor_name", sa.String(length=120), nullable=False),
        sa.Column("actor_role", sa.String(length=24), nullable=False),
        sa.Column("resource_name", sa.String(length=180), nullable=False),
        sa.Column("action", sa.String(length=64), nullable=False),
        sa.Column("outcome", sa.String(length=32), nullable=False),
        sa.Column(
            "details",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
        ),
        sa.Column("prev_hash", sa.String(length=64), nullable=False),
        sa.Column("entry_hash", sa.String(length=64), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.UniqueConstraint(
            "tenant_id",
            "seq_num",
            name="uq_audit_log_worm_tenant_seq",
        ),
    )
    op.create_index(
        "ix_audit_log_worm_tenant_seq",
        "audit_log_worm",
        ["tenant_id", "seq_num"],
    )


def _enable_rls_and_worm_controls() -> None:
    op.execute("ALTER TABLE tenants ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE tenants FORCE ROW LEVEL SECURITY")
    op.execute(
        """
        CREATE POLICY tenant_self_isolation_policy ON tenants
            USING (id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
            WITH CHECK (id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
        """
    )

    for table_name in _TENANT_SCOPED_TABLES:
        op.execute(f"ALTER TABLE {table_name} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table_name} FORCE ROW LEVEL SECURITY")
        op.execute(
            f"""
            CREATE POLICY {table_name}_tenant_isolation_policy ON {table_name}
                USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
                WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
            """
        )

    # WORM trigger blocking UPDATE and DELETE on audit_log_worm
    op.execute(
        """
        CREATE OR REPLACE FUNCTION prevent_audit_log_worm_mutation()
        RETURNS TRIGGER
        LANGUAGE plpgsql
        AS $$
        BEGIN
            RAISE EXCEPTION 'audit_log_worm is immutable (WORM): % is forbidden', TG_OP
                USING ERRCODE = '55000';
        END;
        $$;
        """
    )
    op.execute(
        """
        CREATE TRIGGER trg_audit_log_worm_immutable
            BEFORE UPDATE OR DELETE ON audit_log_worm
            FOR EACH ROW
            EXECUTE FUNCTION prevent_audit_log_worm_mutation();
        """
    )

    # Scoped SECURITY DEFINER lookup for pre-authentication Bearer token validation
    op.execute(
        """
        CREATE OR REPLACE FUNCTION resolve_api_token(p_token_hash VARCHAR)
        RETURNS TABLE(
            token_id UUID,
            tenant_id UUID,
            tenant_slug VARCHAR,
            tenant_name VARCHAR,
            tenant_active BOOLEAN,
            role VARCHAR,
            label VARCHAR,
            revoked_at TIMESTAMPTZ,
            expires_at TIMESTAMPTZ
        )
        LANGUAGE sql
        SECURITY DEFINER
        SET search_path = public
        AS $$
            SELECT
                tok.id AS token_id,
                tok.tenant_id,
                t.slug AS tenant_slug,
                t.name AS tenant_name,
                t.is_active AS tenant_active,
                tok.role,
                tok.label,
                tok.revoked_at,
                tok.expires_at
            FROM api_tokens tok
            JOIN tenants t ON t.id = tok.tenant_id
            WHERE tok.token_hash = p_token_hash
            LIMIT 1;
        $$;
        """
    )
    op.execute("REVOKE ALL ON FUNCTION resolve_api_token(VARCHAR) FROM PUBLIC")

    # PG17 security_invoker executive summary view (enforces caller RLS on all joined tables)
    op.execute(
        """
        CREATE OR REPLACE VIEW v_tenant_repository_posture
        WITH (security_invoker = true)
        AS
        SELECT
            r.id AS repository_id,
            r.tenant_id,
            r.slug,
            r.display_name,
            r.declared_tier,
            r.qa11x_version,
            (r.hmac_key_ciphertext IS NOT NULL) AS hmac_configured,
            r.fleet_lock_sha256,
            r.fleet_version,
            r.fleet_drift_count,
            la.verdict AS latest_verdict,
            la.risk_level AS latest_risk_level,
            la.signature_status AS latest_signature_status,
            la.line_coverage_pct AS latest_line_coverage_pct,
            la.branch_coverage_pct AS latest_branch_coverage_pct,
            la.generated_at_utc AS latest_attestation_at,
            la.git_head_sha AS latest_git_head_sha,
            COALESCE(ls.critical_count, 0) AS latest_sarif_critical,
            COALESCE(ls.high_count, 0) AS latest_sarif_high,
            COALESCE(ls.medium_count, 0) AS latest_sarif_medium,
            COALESCE(ls.low_count, 0) AS latest_sarif_low,
            COALESCE(ls.suppression_count, 0) AS latest_suppression_count,
            ls.created_at AS latest_sarif_at
        FROM repositories r
        LEFT JOIN LATERAL (
            SELECT
                a.verdict,
                a.risk_level,
                a.signature_status,
                a.line_coverage_pct,
                a.branch_coverage_pct,
                a.generated_at_utc,
                a.git_head_sha
            FROM attestations a
            WHERE a.repository_id = r.id
            ORDER BY a.created_at DESC
            LIMIT 1
        ) la ON true
        LEFT JOIN LATERAL (
            SELECT
                s.critical_count,
                s.high_count,
                s.medium_count,
                s.low_count,
                s.suppression_count,
                s.created_at
            FROM sarif_reports s
            WHERE s.repository_id = r.id
            ORDER BY s.created_at DESC
            LIMIT 1
        ) ls ON true;
        """
    )

    # Explicit least-privilege grants to app_runtime_user when present
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'app_runtime_user') THEN
                GRANT SELECT ON tenants TO app_runtime_user;
                GRANT SELECT, INSERT, UPDATE ON api_tokens TO app_runtime_user;
                GRANT SELECT, INSERT, UPDATE, DELETE ON repositories TO app_runtime_user;
                GRANT SELECT, INSERT ON attestations TO app_runtime_user;
                GRANT SELECT, INSERT ON sarif_reports TO app_runtime_user;
                GRANT SELECT, INSERT ON idempotency_records TO app_runtime_user;
                GRANT SELECT, INSERT ON audit_log_worm TO app_runtime_user;
                REVOKE UPDATE, DELETE, TRUNCATE ON audit_log_worm FROM app_runtime_user;
                GRANT SELECT ON v_tenant_repository_posture TO app_runtime_user;
                GRANT EXECUTE ON FUNCTION resolve_api_token(VARCHAR) TO app_runtime_user;
                GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO app_runtime_user;
            END IF;
        END
        $$;
        """
    )


def upgrade() -> None:
    """Create multi-tenant RLS schema, WORM triggers, and security_invoker views."""
    _create_core_tables()
    _create_evidence_and_audit_tables()
    _enable_rls_and_worm_controls()


def downgrade() -> None:
    """Drop views, functions, triggers, and all QA-11X Hub tables."""
    op.execute("DROP VIEW IF EXISTS v_tenant_repository_posture")
    op.execute("DROP FUNCTION IF EXISTS resolve_api_token(VARCHAR)")
    op.execute("DROP TRIGGER IF EXISTS trg_audit_log_worm_immutable ON audit_log_worm")
    op.execute("DROP FUNCTION IF EXISTS prevent_audit_log_worm_mutation()")
    op.drop_index("ix_audit_log_worm_tenant_seq", table_name="audit_log_worm")
    op.drop_table("audit_log_worm")
    op.drop_table("idempotency_records")
    op.drop_index("ix_sarif_reports_tenant_repo_created", table_name="sarif_reports")
    op.drop_table("sarif_reports")
    op.drop_index("ix_attestations_tenant_repo_created", table_name="attestations")
    op.drop_table("attestations")
    op.drop_table("repositories")
    op.drop_index("ix_api_tokens_tenant_id", table_name="api_tokens")
    op.drop_table("api_tokens")
    op.drop_table("tenants")
