"""Migrate the remaining application, auth, provider and automation tables.

The revision completes table coverage for the SQLite schema catalog. PostgreSQL
uses native timestamps, booleans and bytea; the audit queue includes a fencing
token required by the separately tested multi-worker queue implementation.
"""
from alembic import op
import sqlalchemy as sa

revision = "0002_application_schema"
down_revision = "0001_core_tenancy"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "audit_queue",
        sa.Column("audit_id", sa.Text(), sa.ForeignKey("audits.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("max_pages", sa.Integer(), nullable=False),
        sa.Column("max_depth", sa.Integer(), nullable=False),
        sa.Column("timeout", sa.Float(), nullable=False),
        sa.Column("status", sa.Text(), nullable=False),
        sa.Column("attempt_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("cancel_requested", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("worker_id", sa.Text()),
        sa.Column("lease_expires_at", sa.DateTime(timezone=True)),
        sa.Column("fencing_token", sa.BigInteger(), nullable=False, server_default="0"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_error", sa.Text()),
        sa.CheckConstraint("max_pages > 0", name="ck_audit_queue_max_pages"),
        sa.CheckConstraint("max_depth >= 0", name="ck_audit_queue_max_depth"),
        sa.CheckConstraint("timeout > 0", name="ck_audit_queue_timeout"),
        sa.CheckConstraint("status IN ('queued', 'running', 'completed', 'failed')", name="ck_audit_queue_status"),
        sa.CheckConstraint("attempt_count >= 0", name="ck_audit_queue_attempt_count"),
        sa.CheckConstraint("fencing_token >= 0", name="ck_audit_queue_fencing_token"),
    )
    op.create_index("idx_audit_queue_status_created", "audit_queue", ["status", "created_at", "audit_id"])
    op.create_index(
        "idx_audit_queue_live_tenant_lease", "audit_queue", ["status", "lease_expires_at"],
        postgresql_where=sa.text("status = 'running'"),
    )

    op.create_table(
        "audit_idempotency",
        sa.Column("owner_scope", sa.Text(), primary_key=True),
        sa.Column("key_hash", sa.Text(), primary_key=True),
        sa.Column("request_hash", sa.Text(), nullable=False),
        sa.Column("audit_id", sa.Text(), sa.ForeignKey("audits.id", ondelete="CASCADE"), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("idx_audit_idempotency_created", "audit_idempotency", ["created_at"])

    op.create_table(
        "audit_progress",
        sa.Column("audit_id", sa.Text(), sa.ForeignKey("audits.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("stage", sa.Text(), nullable=False, server_default="queued"),
        sa.Column("pages_crawled", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("pages_skipped", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("pages_discovered", sa.Integer()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_table(
        "audit_progress_events",
        sa.Column("id", sa.BigInteger(), sa.Identity(), primary_key=True),
        sa.Column("audit_id", sa.Text(), sa.ForeignKey("audits.id", ondelete="CASCADE"), nullable=False),
        sa.Column("stage", sa.Text(), nullable=False),
        sa.Column("pages_crawled", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("pages_skipped", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("pages_discovered", sa.Integer()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("idx_audit_progress_events_audit_id", "audit_progress_events", ["audit_id", "id"])

    op.create_table(
        "domain_verifications",
        sa.Column("id", sa.Text(), primary_key=True),
        sa.Column("project_id", sa.Text(), sa.ForeignKey("projects.id", ondelete="CASCADE"), nullable=False),
        sa.Column("organization_id", sa.Text()),
        sa.Column("hostname", sa.Text(), nullable=False),
        sa.Column("origin", sa.Text(), nullable=False),
        sa.Column("verification_path", sa.Text(), nullable=False),
        sa.Column("token_hash", sa.Text(), nullable=False),
        sa.Column("method", sa.Text(), nullable=False),
        sa.Column("status", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("verified_at", sa.DateTime(timezone=True)),
        sa.CheckConstraint("method IN ('https_file', 'dns_txt')", name="ck_domain_verifications_method"),
        sa.CheckConstraint("status IN ('pending', 'verified', 'expired')", name="ck_domain_verifications_status"),
    )
    op.create_index("idx_domain_verifications_project", "domain_verifications", ["project_id", sa.text("created_at DESC")])

    op.create_table(
        "oidc_login_transactions",
        sa.Column("state_hash", sa.Text(), primary_key=True),
        sa.Column("nonce", sa.Text(), nullable=False),
        sa.Column("code_verifier", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("idx_oidc_transactions_expiry", "oidc_login_transactions", ["expires_at"])
    op.create_table(
        "browser_sessions",
        sa.Column("id", sa.Text(), primary_key=True),
        sa.Column("token_hash", sa.Text(), nullable=False, unique=True),
        sa.Column("user_id", sa.Text(), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
        sa.Column("organization_id", sa.Text(), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("csrf_hash", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True)),
    )
    op.create_index("idx_browser_sessions_user", "browser_sessions", ["user_id", "expires_at"])
    op.create_index("idx_browser_sessions_expiry", "browser_sessions", ["expires_at"])

    op.create_table(
        "gsc_oauth_states",
        sa.Column("state_hash", sa.Text(), primary_key=True),
        sa.Column("organization_id", sa.Text(), nullable=False),
        sa.Column("user_id", sa.Text(), nullable=False),
        sa.Column("code_verifier", sa.Text(), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("idx_gsc_oauth_states_expiry", "gsc_oauth_states", ["expires_at"])
    op.create_table(
        "gsc_connections",
        sa.Column("organization_id", sa.Text(), primary_key=True),
        sa.Column("refresh_token_ciphertext", sa.LargeBinary(), nullable=False),
        sa.Column("connected_by", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_table(
        "gsc_sync_schedules",
        sa.Column("id", sa.Text(), primary_key=True),
        sa.Column("organization_id", sa.Text(), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("site_url", sa.Text(), nullable=False),
        sa.Column("dimension", sa.Text(), nullable=False),
        sa.Column("row_limit", sa.Integer(), nullable=False),
        sa.Column("lookback_days", sa.Integer(), nullable=False),
        sa.Column("frequency_hours", sa.Integer(), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("next_run_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_run_at", sa.DateTime(timezone=True)),
        sa.Column("last_error", sa.Text()),
        sa.Column("worker_id", sa.Text()),
        sa.Column("lease_expires_at", sa.DateTime(timezone=True)),
        sa.Column("created_by_user_id", sa.Text(), sa.ForeignKey("users.id", ondelete="SET NULL")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("organization_id", "site_url", "dimension", name="uq_gsc_schedule_org_site_dimension"),
        sa.CheckConstraint("dimension IN ('query', 'page')", name="ck_gsc_schedule_dimension"),
        sa.CheckConstraint("row_limit BETWEEN 1 AND 25000", name="ck_gsc_schedule_row_limit"),
        sa.CheckConstraint("lookback_days BETWEEN 7 AND 90", name="ck_gsc_schedule_lookback"),
        sa.CheckConstraint("frequency_hours BETWEEN 6 AND 168", name="ck_gsc_schedule_frequency"),
    )
    op.create_index("idx_gsc_sync_schedules_due", "gsc_sync_schedules", ["enabled", "next_run_at"])

    op.create_table(
        "bing_oauth_states",
        sa.Column("state_hash", sa.Text(), primary_key=True),
        sa.Column("organization_id", sa.Text(), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("user_id", sa.Text(), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("idx_bing_oauth_states_expiry", "bing_oauth_states", ["expires_at"])
    op.create_table(
        "bing_connections",
        sa.Column("organization_id", sa.Text(), sa.ForeignKey("organizations.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("refresh_token_ciphertext", sa.LargeBinary(), nullable=False),
        sa.Column("connected_by", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_table(
        "bing_syncs",
        sa.Column("id", sa.Text(), primary_key=True),
        sa.Column("organization_id", sa.Text(), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("site_url", sa.Text(), nullable=False),
        sa.Column("start_date", sa.Date(), nullable=False),
        sa.Column("end_date", sa.Date(), nullable=False),
        sa.Column("report_json", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("idx_bing_syncs_org_created", "bing_syncs", ["organization_id", sa.text("created_at DESC")])
    op.create_table(
        "bing_sync_schedules",
        sa.Column("id", sa.Text(), primary_key=True),
        sa.Column("organization_id", sa.Text(), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("site_url", sa.Text(), nullable=False),
        sa.Column("lookback_days", sa.Integer(), nullable=False),
        sa.Column("frequency_hours", sa.Integer(), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("next_run_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_run_at", sa.DateTime(timezone=True)),
        sa.Column("last_error", sa.Text()),
        sa.Column("worker_id", sa.Text()),
        sa.Column("lease_expires_at", sa.DateTime(timezone=True)),
        sa.Column("created_by_user_id", sa.Text(), sa.ForeignKey("users.id", ondelete="SET NULL")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("organization_id", "site_url", name="uq_bing_schedule_org_site"),
        sa.CheckConstraint("lookback_days BETWEEN 7 AND 90", name="ck_bing_schedule_lookback"),
        sa.CheckConstraint("frequency_hours BETWEEN 6 AND 168", name="ck_bing_schedule_frequency"),
    )
    op.create_index("idx_bing_sync_schedules_due", "bing_sync_schedules", ["enabled", "next_run_at"])

    op.create_table(
        "wordpress_connections",
        sa.Column("organization_id", sa.Text(), primary_key=True),
        sa.Column("site_url", sa.Text(), nullable=False),
        sa.Column("username", sa.Text(), nullable=False),
        sa.Column("encrypted_application_password", sa.LargeBinary(), nullable=False),
        sa.Column("wp_user_id", sa.Integer(), nullable=False),
        sa.Column("wp_user_name", sa.Text(), nullable=False),
        sa.Column("roles_json", sa.Text(), nullable=False),
        sa.Column("capabilities_json", sa.Text(), nullable=False),
        sa.Column("write_enabled", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_table(
        "wordpress_post_locks",
        sa.Column("organization_id", sa.Text(), sa.ForeignKey("organizations.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("site_url", sa.Text(), primary_key=True),
        sa.Column("post_id", sa.Integer(), primary_key=True),
        sa.Column("lock_token", sa.Text(), nullable=False),
        sa.Column("status", sa.Text(), nullable=False),
        sa.Column("lease_expires_at", sa.DateTime(timezone=True)),
        sa.Column("reason", sa.Text()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("status IN ('active', 'needs_reconciliation')", name="ck_wordpress_post_locks_status"),
    )

    op.create_table(
        "wordpress_drafts",
        sa.Column("id", sa.Text(), primary_key=True),
        sa.Column("organization_id", sa.Text(), nullable=False),
        sa.Column("site_url", sa.Text(), nullable=False),
        sa.Column("post_id", sa.BigInteger(), nullable=False),
        sa.Column("post_link", sa.Text(), nullable=False),
        sa.Column("audit_id", sa.Text(), nullable=False),
        sa.Column("current_title", sa.Text(), nullable=False),
        sa.Column("current_excerpt", sa.Text(), nullable=False),
        sa.Column("proposed_title", sa.Text(), nullable=False),
        sa.Column("proposed_excerpt", sa.Text(), nullable=False),
        sa.Column("rationale", sa.Text(), nullable=False),
        sa.Column("based_on_codes_json", sa.Text(), nullable=False),
        sa.Column("limitations_json", sa.Text(), nullable=False),
        sa.Column("provider_model", sa.Text(), nullable=False),
        sa.Column("decision", sa.Text(), nullable=False, server_default="pending"),
        sa.Column("decision_comment", sa.Text(), nullable=False, server_default=""),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("decision IN ('pending', 'approved', 'rejected')", name="ck_wordpress_drafts_decision"),
    )
    op.create_index("idx_wordpress_drafts_org_created", "wordpress_drafts", ["organization_id", sa.text("created_at DESC")])
    op.create_table(
        "wordpress_draft_executions",
        sa.Column("draft_id", sa.Text(), sa.ForeignKey("wordpress_drafts.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("organization_id", sa.Text(), nullable=False),
        sa.Column("post_id", sa.BigInteger(), nullable=False),
        sa.Column("before_title", sa.Text(), nullable=False),
        sa.Column("before_excerpt", sa.Text(), nullable=False),
        sa.Column("after_title", sa.Text(), nullable=False),
        sa.Column("after_excerpt", sa.Text(), nullable=False),
        sa.Column("status", sa.Text(), nullable=False),
        sa.Column("applied_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("rolled_back_at", sa.DateTime(timezone=True)),
        sa.Column("actor_user_id", sa.Text()),
        sa.CheckConstraint("status IN ('applying', 'applied', 'rolling_back', 'rolled_back', 'needs_reconciliation')", name="ck_wordpress_draft_executions_status"),
    )
    op.create_index("idx_wordpress_draft_executions_org", "wordpress_draft_executions", ["organization_id", sa.text("applied_at DESC")])

    op.create_table(
        "gsc_syncs",
        sa.Column("id", sa.Text(), primary_key=True),
        sa.Column("organization_id", sa.Text(), nullable=False),
        sa.Column("site_url", sa.Text(), nullable=False),
        sa.Column("start_date", sa.Date(), nullable=False),
        sa.Column("end_date", sa.Date(), nullable=False),
        sa.Column("dimension", sa.Text(), nullable=False),
        sa.Column("report_json", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("idx_gsc_syncs_org_created", "gsc_syncs", ["organization_id", sa.text("created_at DESC")])
    op.create_table(
        "fix_decisions",
        sa.Column("proposal_id", sa.Text(), primary_key=True),
        sa.Column("audit_id", sa.Text(), sa.ForeignKey("audits.id", ondelete="CASCADE"), nullable=False),
        sa.Column("organization_id", sa.Text()),
        sa.Column("actor_user_id", sa.Text()),
        sa.Column("decision", sa.Text(), nullable=False),
        sa.Column("comment", sa.Text(), nullable=False, server_default=""),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("decision IN ('approved', 'rejected', 'pending')", name="ck_fix_decisions_decision"),
    )
    op.create_index("idx_fix_decisions_audit", "fix_decisions", ["audit_id", sa.text("updated_at DESC")])
    op.create_table(
        "ai_analyses",
        sa.Column("id", sa.Text(), primary_key=True),
        sa.Column("organization_id", sa.Text()),
        sa.Column("audit_id", sa.Text(), sa.ForeignKey("audits.id", ondelete="CASCADE"), nullable=False),
        sa.Column("analysis_json", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("idx_ai_analyses_audit_created", "ai_analyses", ["audit_id", sa.text("created_at DESC")])
    op.create_table(
        "visibility_imports",
        sa.Column("id", sa.Text(), primary_key=True),
        sa.Column("organization_id", sa.Text()),
        sa.Column("source_name", sa.Text(), nullable=False),
        sa.Column("report_json", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("idx_visibility_org_created", "visibility_imports", ["organization_id", sa.text("created_at DESC")])


def downgrade() -> None:
    op.drop_index("idx_visibility_org_created", table_name="visibility_imports")
    op.drop_table("visibility_imports")
    op.drop_index("idx_ai_analyses_audit_created", table_name="ai_analyses")
    op.drop_table("ai_analyses")
    op.drop_index("idx_fix_decisions_audit", table_name="fix_decisions")
    op.drop_table("fix_decisions")
    op.drop_index("idx_gsc_syncs_org_created", table_name="gsc_syncs")
    op.drop_table("gsc_syncs")
    op.drop_index("idx_wordpress_draft_executions_org", table_name="wordpress_draft_executions")
    op.drop_table("wordpress_draft_executions")
    op.drop_index("idx_wordpress_drafts_org_created", table_name="wordpress_drafts")
    op.drop_table("wordpress_drafts")
    op.drop_table("wordpress_post_locks")
    op.drop_table("wordpress_connections")
    op.drop_index("idx_bing_sync_schedules_due", table_name="bing_sync_schedules")
    op.drop_table("bing_sync_schedules")
    op.drop_index("idx_bing_syncs_org_created", table_name="bing_syncs")
    op.drop_table("bing_syncs")
    op.drop_index("idx_bing_oauth_states_expiry", table_name="bing_oauth_states")
    op.drop_table("bing_connections")
    op.drop_table("bing_oauth_states")
    op.drop_index("idx_gsc_sync_schedules_due", table_name="gsc_sync_schedules")
    op.drop_table("gsc_sync_schedules")
    op.drop_table("gsc_connections")
    op.drop_index("idx_gsc_oauth_states_expiry", table_name="gsc_oauth_states")
    op.drop_table("gsc_oauth_states")
    op.drop_index("idx_browser_sessions_expiry", table_name="browser_sessions")
    op.drop_index("idx_browser_sessions_user", table_name="browser_sessions")
    op.drop_table("browser_sessions")
    op.drop_index("idx_oidc_transactions_expiry", table_name="oidc_login_transactions")
    op.drop_table("oidc_login_transactions")
    op.drop_index("idx_domain_verifications_project", table_name="domain_verifications")
    op.drop_table("domain_verifications")
    op.drop_index("idx_audit_progress_events_audit_id", table_name="audit_progress_events")
    op.drop_table("audit_progress_events")
    op.drop_table("audit_progress")
    op.drop_index("idx_audit_idempotency_created", table_name="audit_idempotency")
    op.drop_table("audit_idempotency")
    op.drop_index("idx_audit_queue_live_tenant_lease", table_name="audit_queue")
    op.drop_index("idx_audit_queue_status_created", table_name="audit_queue")
    op.drop_table("audit_queue")
