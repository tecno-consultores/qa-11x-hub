# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""v0.2.0-v0.3.0 schema: R1 nullable attestation fields, stacks, SARIF dedup/aging, compliance & CI gate tables.

Revision ID: 20261214_0002
Revises: 20261213_0001
Create Date: 2026-12-14 11:00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "20261214_0002"
down_revision: str | None = "20261213_0001"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_NEW_RLS_TABLES: tuple[str, ...] = (
    "sarif_findings",
    "compliance_manifests",
    "ci_gate_runs",
)


def _alter_existing_tables() -> None:
    op.add_column(
        "repositories",
        sa.Column("stacks", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
    )
    op.alter_column(
        "attestations",
        "manifest_sha256",
        existing_type=sa.String(length=64),
        nullable=True,
    )
    op.alter_column(
        "attestations",
        "line_coverage_pct",
        existing_type=sa.Numeric(6, 2),
        nullable=True,
    )
    op.alter_column(
        "attestations",
        "branch_coverage_pct",
        existing_type=sa.Numeric(6, 2),
        nullable=True,
    )


def _create_sarif_findings_table() -> None:
    op.create_table(
        "sarif_findings",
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
        sa.Column("fingerprint", sa.String(length=64), nullable=False),
        sa.Column("rule_id", sa.String(length=120), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("artifact_uri", sa.String(length=240), nullable=False),
        sa.Column(
            "start_line", sa.Integer(), nullable=False, server_default=sa.text("0")
        ),
        sa.Column(
            "is_suppressed",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("false"),
        ),
        sa.Column("suppression_justification", sa.String(length=200), nullable=True),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column(
            "occurrences", sa.Integer(), nullable=False, server_default=sa.text("1")
        ),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "suppression_first_seen_at", sa.DateTime(timezone=True), nullable=True
        ),
        sa.UniqueConstraint(
            "tenant_id",
            "repository_id",
            "fingerprint",
            name="uq_sarif_findings_tenant_repo_fp",
        ),
    )
    op.create_index(
        "ix_sarif_findings_tenant_repo_status",
        "sarif_findings",
        ["tenant_id", "repository_id", "status"],
    )


def _create_compliance_and_ci_tables() -> None:
    op.create_table(
        "compliance_manifests",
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
        sa.Column("bundle_version", sa.String(length=32), nullable=False),
        sa.Column("generated_at_utc", sa.DateTime(timezone=True), nullable=False),
        sa.Column("commit_sha", sa.String(length=64), nullable=False),
        sa.Column("verdict", sa.String(length=32), nullable=False),
        sa.Column("signature_status", sa.String(length=32), nullable=False),
        sa.Column("manifest_sha256", sa.String(length=64), nullable=False),
        sa.Column("hmac_sha256", sa.String(length=64), nullable=True),
        sa.Column("files_count", sa.Integer(), nullable=False),
        sa.Column(
            "resolved_counts",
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
            name="uq_compliance_manifests_tenant_idempotency",
        ),
    )
    op.create_index(
        "ix_compliance_manifests_tenant_repo_created",
        "compliance_manifests",
        ["tenant_id", "repository_id", "created_at"],
    )

    op.create_table(
        "ci_gate_runs",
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
        sa.Column("schema_version", sa.String(length=16), nullable=False),
        sa.Column("provider", sa.String(length=32), nullable=False),
        sa.Column("tier", sa.String(length=24), nullable=False),
        sa.Column("lang", sa.String(length=16), nullable=False),
        sa.Column("verdict", sa.String(length=32), nullable=False),
        sa.Column("exit_code", sa.Integer(), nullable=False),
        sa.Column(
            "skipped_gates", sa.Integer(), nullable=False, server_default=sa.text("0")
        ),
        sa.Column("blast_plan_tier", sa.String(length=32), nullable=True),
        sa.Column("estimated_savings_pct", sa.Integer(), nullable=True),
        sa.Column("graph_status", sa.String(length=32), nullable=True),
        sa.Column("sarif_path", sa.String(length=240), nullable=True),
        sa.Column("verdict_sha", sa.String(length=64), nullable=True),
        sa.Column("exports", sa.String(length=240), nullable=True),
        sa.Column(
            "summary_metadata",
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
            name="uq_ci_gate_runs_tenant_idempotency",
        ),
    )
    op.create_index(
        "ix_ci_gate_runs_tenant_repo_created",
        "ci_gate_runs",
        ["tenant_id", "repository_id", "created_at"],
    )


def _enable_rls_views_and_grants() -> None:
    for table_name in _NEW_RLS_TABLES:
        op.execute(f"ALTER TABLE {table_name} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table_name} FORCE ROW LEVEL SECURITY")
        op.execute(
            f"""
            CREATE POLICY {table_name}_tenant_isolation_policy ON {table_name}
                USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
                WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
            """
        )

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
            ls.created_at AS latest_sarif_at,
            r.stacks,
            lci.verdict AS latest_ci_gate_verdict,
            lci.provider AS latest_ci_gate_provider,
            lci.created_at AS latest_ci_gate_at,
            lcm.verdict AS latest_compliance_verdict,
            lcm.manifest_sha256 AS latest_compliance_sha256,
            lcm.created_at AS latest_compliance_at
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
        ) ls ON true
        LEFT JOIN LATERAL (
            SELECT
                c.verdict,
                c.provider,
                c.created_at
            FROM ci_gate_runs c
            WHERE c.repository_id = r.id
            ORDER BY c.created_at DESC
            LIMIT 1
        ) lci ON true
        LEFT JOIN LATERAL (
            SELECT
                m.verdict,
                m.manifest_sha256,
                m.created_at
            FROM compliance_manifests m
            WHERE m.repository_id = r.id
            ORDER BY m.created_at DESC
            LIMIT 1
        ) lcm ON true;
        """
    )

    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'app_runtime_user') THEN
                GRANT SELECT, INSERT, UPDATE ON sarif_findings TO app_runtime_user;
                GRANT SELECT, INSERT ON compliance_manifests TO app_runtime_user;
                GRANT SELECT, INSERT ON ci_gate_runs TO app_runtime_user;
                GRANT SELECT ON v_tenant_repository_posture TO app_runtime_user;
            END IF;
        END
        $$;
        """
    )


def upgrade() -> None:
    """Apply v0.2.0-v0.3.0 schema, RLS policies, view extensions, and runtime grants."""
    _alter_existing_tables()
    _create_sarif_findings_table()
    _create_compliance_and_ci_tables()
    _enable_rls_views_and_grants()


def downgrade() -> None:
    """Revert v0.2.0-v0.3.0 tables, view extensions, and nullable alterations."""
    op.execute("DROP VIEW IF EXISTS v_tenant_repository_posture")
    op.drop_index("ix_ci_gate_runs_tenant_repo_created", table_name="ci_gate_runs")
    op.drop_table("ci_gate_runs")
    op.drop_index(
        "ix_compliance_manifests_tenant_repo_created",
        table_name="compliance_manifests",
    )
    op.drop_table("compliance_manifests")
    op.drop_index("ix_sarif_findings_tenant_repo_status", table_name="sarif_findings")
    op.drop_table("sarif_findings")
    op.drop_column("repositories", "stacks")
    op.alter_column(
        "attestations",
        "branch_coverage_pct",
        existing_type=sa.Numeric(6, 2),
        nullable=False,
    )
    op.alter_column(
        "attestations",
        "line_coverage_pct",
        existing_type=sa.Numeric(6, 2),
        nullable=False,
    )
    op.alter_column(
        "attestations",
        "manifest_sha256",
        existing_type=sa.String(length=64),
        nullable=False,
    )
