"""Create PostgreSQL core project and tenant identity tables."""
from alembic import op
import sqlalchemy as sa

revision = "0001_core_tenancy"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "organizations",
        sa.Column("id", sa.Text(), primary_key=True),
        sa.Column("name", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("length(trim(name)) BETWEEN 1 AND 120", name="ck_organizations_name_length"),
    )
    op.create_table(
        "users",
        sa.Column("id", sa.Text(), primary_key=True),
        sa.Column("identity_provider", sa.Text(), nullable=False),
        sa.Column("external_subject", sa.Text(), nullable=False),
        sa.Column("email", sa.Text()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("identity_provider", "external_subject", name="uq_users_identity_subject"),
    )
    op.create_table(
        "projects",
        sa.Column("id", sa.Text(), primary_key=True),
        sa.Column("name", sa.Text(), nullable=False),
        sa.Column("base_url", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("organization_id", sa.Text(), sa.ForeignKey("organizations.id", ondelete="CASCADE")),
    )
    op.create_index("idx_projects_organization", "projects", ["organization_id", sa.text("created_at DESC")])
    op.create_table(
        "audits",
        sa.Column("id", sa.Text(), primary_key=True),
        sa.Column("project_id", sa.Text(), sa.ForeignKey("projects.id", ondelete="CASCADE"), nullable=False),
        sa.Column("status", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("finished_at", sa.DateTime(timezone=True)),
        sa.Column("report_json", sa.Text()),
        sa.Column("error", sa.Text()),
        sa.CheckConstraint("status IN ('queued', 'running', 'completed', 'failed')", name="ck_audits_status"),
    )
    op.create_index("idx_audits_project_created", "audits", ["project_id", sa.text("created_at DESC")])
    op.create_table(
        "memberships",
        sa.Column("organization_id", sa.Text(), sa.ForeignKey("organizations.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("user_id", sa.Text(), sa.ForeignKey("users.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("role", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("role IN ('owner', 'admin', 'member', 'viewer')", name="ck_memberships_role"),
    )
    op.create_table(
        "tenant_api_keys",
        sa.Column("id", sa.Text(), primary_key=True),
        sa.Column("organization_id", sa.Text(), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("name", sa.Text(), nullable=False),
        sa.Column("prefix", sa.Text(), nullable=False, unique=True),
        sa.Column("secret_hash", sa.Text(), nullable=False),
        sa.Column("scopes_json", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True)),
        sa.Column("last_used_at", sa.DateTime(timezone=True)),
        sa.Column("revoked_at", sa.DateTime(timezone=True)),
        sa.CheckConstraint("length(trim(name)) BETWEEN 1 AND 100", name="ck_tenant_api_keys_name_length"),
    )
    op.create_index("idx_tenant_api_keys_org", "tenant_api_keys", ["organization_id", sa.text("created_at DESC")])
    op.create_table(
        "tenant_audit_events",
        sa.Column("id", sa.Text(), primary_key=True),
        sa.Column("organization_id", sa.Text(), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("actor_user_id", sa.Text(), sa.ForeignKey("users.id", ondelete="SET NULL")),
        sa.Column("actor_key_id", sa.Text(), sa.ForeignKey("tenant_api_keys.id", ondelete="SET NULL")),
        sa.Column("action", sa.Text(), nullable=False),
        sa.Column("resource_type", sa.Text(), nullable=False),
        sa.Column("resource_id", sa.Text()),
        sa.Column("metadata_json", sa.Text(), nullable=False, server_default=sa.text("'{}'")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("idx_tenant_events_org_created", "tenant_audit_events", ["organization_id", sa.text("created_at DESC")])
    op.create_table(
        "api_rate_limits",
        sa.Column("subject_type", sa.Text(), primary_key=True),
        sa.Column("subject_id", sa.Text(), primary_key=True),
        sa.Column("bucket", sa.Text(), primary_key=True),
        sa.Column("window_start", sa.BigInteger(), primary_key=True),
        sa.Column("request_count", sa.BigInteger(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("request_count >= 0", name="ck_api_rate_limits_request_count"),
    )
    op.create_index("idx_api_rate_limits_window", "api_rate_limits", ["window_start"])
    op.create_table(
        "organization_invitations",
        sa.Column("id", sa.Text(), primary_key=True),
        sa.Column("organization_id", sa.Text(), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("email", sa.Text(), nullable=False),
        sa.Column("role", sa.Text(), nullable=False),
        sa.Column("token_hash", sa.Text(), nullable=False, unique=True),
        sa.Column("invited_by_user_id", sa.Text(), sa.ForeignKey("users.id"), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("accepted_at", sa.DateTime(timezone=True)),
        sa.Column("accepted_by_user_id", sa.Text(), sa.ForeignKey("users.id")),
        sa.Column("revoked_at", sa.DateTime(timezone=True)),
        sa.CheckConstraint("role IN ('owner', 'admin', 'member', 'viewer')", name="ck_organization_invitations_role"),
    )
    op.create_index("idx_org_invitations_org", "organization_invitations", ["organization_id", sa.text("created_at DESC")])
    op.create_index("idx_org_invitations_email", "organization_invitations", ["email", "expires_at"])


def downgrade() -> None:
    op.drop_table("organization_invitations")
    op.drop_index("idx_api_rate_limits_window", table_name="api_rate_limits")
    op.drop_table("api_rate_limits")
    op.drop_index("idx_tenant_events_org_created", table_name="tenant_audit_events")
    op.drop_table("tenant_audit_events")
    op.drop_index("idx_tenant_api_keys_org", table_name="tenant_api_keys")
    op.drop_table("tenant_api_keys")
    op.drop_table("memberships")
    op.drop_index("idx_audits_project_created", table_name="audits")
    op.drop_table("audits")
    op.drop_index("idx_projects_organization", table_name="projects")
    op.drop_table("projects")
    op.drop_table("users")
    op.drop_table("organizations")
