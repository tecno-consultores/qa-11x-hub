# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""v1.2.0 schema: mutation metrics, SARIF MTTR resolved_at, fleet_snapshots RLS, and Cosign verification columns.

Revision ID: 20261216_0003
Revises: 20261214_0002
Create Date: 2026-12-16 18:00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "20261216_0003"
down_revision: str | None = "20261214_0002"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Apply strictly additive v1.2.0 schema changes, fleet_snapshots RLS, and posture view."""
    op.add_column(
        "repositories",
        sa.Column("cosign_public_key_pem", sa.Text(), nullable=True),
    )
    op.add_column(
        "attestations",
        sa.Column("cosign_status", sa.String(length=32), nullable=True),
    )
    op.add_column(
        "attestations",
        sa.Column("cosign_bundle_sha256", sa.String(length=64), nullable=True),
    )
    op.add_column(
        "compliance_manifests",
        sa.Column("cosign_status", sa.String(length=32), nullable=True),
    )
    op.add_column(
        "compliance_manifests",
        sa.Column("cosign_bundle_sha256", sa.String(length=64), nullable=True),
    )
    op.add_column(
        "ci_gate_runs",
        sa.Column("mutation_msi_pct", sa.Numeric(5, 2), nullable=True),
    )
    op.add_column(
        "ci_gate_runs",
        sa.Column("mutation_mode", sa.String(length=16), nullable=True),
    )
    op.add_column(
        "sarif_findings",
        sa.Column("resolved_at", sa.DateTime(timezone=True), nullable=True),
    )

    op.create_table(
        "fleet_snapshots",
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
        sa.Column("fleet_lock_sha256", sa.String(length=64), nullable=False),
        sa.Column("fleet_version", sa.String(length=32), nullable=False),
        sa.Column(
            "fleet_drift_count",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("0"),
        ),
        sa.Column("cosign_status", sa.String(length=32), nullable=True),
        sa.Column("cosign_bundle_sha256", sa.String(length=64), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
    )

    op.execute("ALTER TABLE fleet_snapshots ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE fleet_snapshots FORCE ROW LEVEL SECURITY")
    op.execute(
        """
        CREATE POLICY fleet_snapshots_tenant_isolation_policy ON fleet_snapshots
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
            lcm.created_at AS latest_compliance_at,
            (r.cosign_public_key_pem IS NOT NULL) AS cosign_configured,
            la.cosign_status AS latest_cosign_status,
            lci.mutation_msi_pct AS latest_mutation_msi_pct,
            lci.mutation_mode AS latest_mutation_mode,
            lcm.cosign_status AS latest_compliance_cosign_status
        FROM repositories r
        LEFT JOIN LATERAL (
            SELECT
                a.verdict,
                a.risk_level,
                a.signature_status,
                a.line_coverage_pct,
                a.branch_coverage_pct,
                a.generated_at_utc,
                a.git_head_sha,
                a.cosign_status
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
                c.created_at,
                c.mutation_msi_pct,
                c.mutation_mode
            FROM ci_gate_runs c
            WHERE c.repository_id = r.id
            ORDER BY c.created_at DESC
            LIMIT 1
        ) lci ON true
        LEFT JOIN LATERAL (
            SELECT
                m.verdict,
                m.manifest_sha256,
                m.created_at,
                m.cosign_status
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
                GRANT SELECT, INSERT ON fleet_snapshots TO app_runtime_user;
                GRANT SELECT ON v_tenant_repository_posture TO app_runtime_user;
            END IF;
        END
        $$;
        """
    )

    with op.get_context().autocommit_block():
        op.create_index(
            "ix_fleet_snapshots_tenant_repo_created",
            "fleet_snapshots",
            ["tenant_id", "repository_id", "created_at"],
            postgresql_concurrently=True,
        )


def downgrade() -> None:
    """Revert v1.2.0 columns, fleet_snapshots table, and posture view extensions."""
    op.execute("DROP VIEW IF EXISTS v_tenant_repository_posture")
    with op.get_context().autocommit_block():
        op.drop_index(
            "ix_fleet_snapshots_tenant_repo_created",
            table_name="fleet_snapshots",
            postgresql_concurrently=True,
        )
    op.drop_table("fleet_snapshots")
    op.drop_column("sarif_findings", "resolved_at")
    op.drop_column("ci_gate_runs", "mutation_mode")
    op.drop_column("ci_gate_runs", "mutation_msi_pct")
    op.drop_column("compliance_manifests", "cosign_bundle_sha256")
    op.drop_column("compliance_manifests", "cosign_status")
    op.drop_column("attestations", "cosign_bundle_sha256")
    op.drop_column("attestations", "cosign_status")
    op.drop_column("repositories", "cosign_public_key_pem")
