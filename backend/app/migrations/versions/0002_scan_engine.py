"""Stages 2-7: scans, assets, services, intel reports, findings, evidence, identities, permissions, links, reports, lab runs.

Revision ID: 0002
Revises: 0001
"""
import sqlalchemy as sa
from alembic import op

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None

TZ = sa.DateTime(timezone=True)
FK = sa.ForeignKey


def upgrade() -> None:
    op.add_column("workspaces", sa.Column("is_sample", sa.Boolean(), nullable=False, server_default=sa.false()))

    op.create_table("scans",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("workspace_id", sa.Integer(), FK("workspaces.id"), nullable=False),
        sa.Column("kind", sa.String(16), nullable=False),
        sa.Column("target", sa.String(512), nullable=False),
        sa.Column("params", sa.JSON(), nullable=False),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("simulated", sa.Boolean(), nullable=False),
        sa.Column("created_by", sa.Integer(), FK("users.id"), nullable=False),
        sa.Column("created_at", TZ, nullable=False),
        sa.Column("started_at", TZ, nullable=True),
        sa.Column("finished_at", TZ, nullable=True),
        sa.Column("summary", sa.JSON(), nullable=False),
        sa.Column("error", sa.Text(), nullable=False))
    op.create_index("ix_scans_workspace_id", "scans", ["workspace_id"])

    op.create_table("assets",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("workspace_id", sa.Integer(), FK("workspaces.id"), nullable=False),
        sa.Column("kind", sa.String(16), nullable=False),
        sa.Column("value", sa.String(255), nullable=False),
        sa.Column("hostname", sa.String(255), nullable=False),
        sa.Column("category", sa.String(32), nullable=False),
        sa.Column("criticality", sa.Integer(), nullable=False),
        sa.Column("source", sa.String(16), nullable=False),
        sa.Column("first_seen", TZ, nullable=False),
        sa.Column("last_seen", TZ, nullable=False),
        sa.Column("meta", sa.JSON(), nullable=False),
        sa.UniqueConstraint("workspace_id", "kind", "value", name="uq_asset_identity"))
    op.create_index("ix_assets_workspace_id", "assets", ["workspace_id"])

    op.create_table("services",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("asset_id", sa.Integer(), FK("assets.id"), nullable=False),
        sa.Column("port", sa.Integer(), nullable=False),
        sa.Column("proto", sa.String(8), nullable=False),
        sa.Column("name", sa.String(64), nullable=False),
        sa.Column("banner", sa.Text(), nullable=False),
        sa.Column("is_http", sa.Boolean(), nullable=False),
        sa.Column("tls", sa.Boolean(), nullable=False),
        sa.Column("source", sa.String(16), nullable=False),
        sa.Column("first_seen", TZ, nullable=False),
        sa.Column("last_seen", TZ, nullable=False),
        sa.UniqueConstraint("asset_id", "port", "proto", name="uq_service_identity"))
    op.create_index("ix_services_asset_id", "services", ["asset_id"])

    op.create_table("intel_reports",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("workspace_id", sa.Integer(), FK("workspaces.id"), nullable=False),
        sa.Column("scan_id", sa.Integer(), FK("scans.id"), nullable=True),
        sa.Column("domain", sa.String(255), nullable=False),
        sa.Column("data", sa.JSON(), nullable=False),
        sa.Column("created_at", TZ, nullable=False))
    op.create_index("ix_intel_reports_workspace_id", "intel_reports", ["workspace_id"])

    op.create_table("findings",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("workspace_id", sa.Integer(), FK("workspaces.id"), nullable=False),
        sa.Column("asset_id", sa.Integer(), FK("assets.id"), nullable=True),
        sa.Column("service_id", sa.Integer(), FK("services.id"), nullable=True),
        sa.Column("scan_id", sa.Integer(), FK("scans.id"), nullable=True),
        sa.Column("rule_id", sa.String(64), nullable=False),
        sa.Column("title", sa.String(200), nullable=False),
        sa.Column("severity", sa.String(16), nullable=False),
        sa.Column("confidence", sa.Integer(), nullable=False),
        sa.Column("risk_score", sa.Float(), nullable=False),
        sa.Column("location", sa.String(1000), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("remediation", sa.Text(), nullable=False),
        sa.Column("path_role", sa.String(16), nullable=False),
        sa.Column("verified", sa.Boolean(), nullable=False),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("source", sa.String(16), nullable=False),
        sa.Column("fingerprint", sa.String(64), nullable=False),
        sa.Column("first_seen", TZ, nullable=False),
        sa.Column("last_seen", TZ, nullable=False),
        sa.UniqueConstraint("workspace_id", "fingerprint", name="uq_finding_fingerprint"))
    op.create_index("ix_findings_workspace_id", "findings", ["workspace_id"])
    op.create_index("ix_findings_asset_id", "findings", ["asset_id"])
    op.create_index("ix_findings_rule_id", "findings", ["rule_id"])

    op.create_table("evidence",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("finding_id", sa.Integer(), FK("findings.id"), nullable=False),
        sa.Column("kind", sa.String(24), nullable=False),
        sa.Column("title", sa.String(200), nullable=False),
        sa.Column("content", sa.Text(), nullable=False),
        sa.Column("data", sa.LargeBinary(), nullable=True),
        sa.Column("content_type", sa.String(64), nullable=False),
        sa.Column("sha256", sa.String(64), nullable=False),
        sa.Column("source", sa.String(16), nullable=False),
        sa.Column("collected_at", TZ, nullable=False))
    op.create_index("ix_evidence_finding_id", "evidence", ["finding_id"])

    op.create_table("identities",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("workspace_id", sa.Integer(), FK("workspaces.id"), nullable=False),
        sa.Column("name", sa.String(120), nullable=False),
        sa.Column("kind", sa.String(32), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("exposed_via_finding_id", sa.Integer(), FK("findings.id"), nullable=True),
        sa.Column("exposure_note", sa.Text(), nullable=False),
        sa.Column("source", sa.String(16), nullable=False),
        sa.UniqueConstraint("workspace_id", "name", name="uq_identity_name"))
    op.create_index("ix_identities_workspace_id", "identities", ["workspace_id"])

    op.create_table("permissions",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("identity_id", sa.Integer(), FK("identities.id"), nullable=False),
        sa.Column("asset_id", sa.Integer(), FK("assets.id"), nullable=False),
        sa.Column("level", sa.String(16), nullable=False),
        sa.Column("note", sa.Text(), nullable=False),
        sa.Column("verified", sa.Boolean(), nullable=False),
        sa.Column("source", sa.String(16), nullable=False))
    op.create_index("ix_permissions_identity_id", "permissions", ["identity_id"])

    op.create_table("asset_links",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("workspace_id", sa.Integer(), FK("workspaces.id"), nullable=False),
        sa.Column("src_asset_id", sa.Integer(), FK("assets.id"), nullable=False),
        sa.Column("dst_asset_id", sa.Integer(), FK("assets.id"), nullable=False),
        sa.Column("kind", sa.String(24), nullable=False),
        sa.Column("note", sa.Text(), nullable=False),
        sa.Column("verified", sa.Boolean(), nullable=False),
        sa.Column("source", sa.String(16), nullable=False))
    op.create_index("ix_asset_links_workspace_id", "asset_links", ["workspace_id"])

    op.create_table("reports",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("workspace_id", sa.Integer(), FK("workspaces.id"), nullable=False),
        sa.Column("title", sa.String(200), nullable=False),
        sa.Column("created_by", sa.Integer(), FK("users.id"), nullable=False),
        sa.Column("created_at", TZ, nullable=False),
        sa.Column("summary", sa.JSON(), nullable=False),
        sa.Column("pdf", sa.LargeBinary(), nullable=False),
        sa.Column("sha256", sa.String(64), nullable=False),
        sa.Column("includes_sample", sa.Boolean(), nullable=False))
    op.create_index("ix_reports_workspace_id", "reports", ["workspace_id"])

    op.create_table("lab_runs",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("workspace_id", sa.Integer(), FK("workspaces.id"), nullable=False),
        sa.Column("lab_id", sa.String(32), nullable=False),
        sa.Column("result", sa.JSON(), nullable=False),
        sa.Column("created_by", sa.Integer(), FK("users.id"), nullable=False),
        sa.Column("created_at", TZ, nullable=False))
    op.create_index("ix_lab_runs_workspace_id", "lab_runs", ["workspace_id"])


def downgrade() -> None:
    for t in ("lab_runs", "reports", "asset_links", "permissions", "identities", "evidence", "findings",
              "intel_reports", "services", "assets", "scans"):
        op.drop_table(t)
    op.drop_column("workspaces", "is_sample")
