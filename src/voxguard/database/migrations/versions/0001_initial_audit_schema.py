"""Initial VoxGuard audit_records schema.

Revision ID: 0001_initial
Revises:
Create Date: 2026-12-04 00:00:00
"""

import sqlalchemy as sa
from alembic import op

revision = "0001_initial"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "audit_records",
        sa.Column("audit_id", sa.String(length=64), nullable=False),
        sa.Column("sequence_number", sa.Integer(), nullable=False),
        sa.Column("conversation_id", sa.String(length=128), nullable=False),
        sa.Column("agent_id", sa.String(length=128), nullable=False),
        sa.Column("idempotency_key", sa.String(length=160), nullable=False),
        sa.Column("payload_sha256", sa.String(length=64), nullable=False),
        sa.Column("policy_profile", sa.String(length=64), nullable=False),
        sa.Column("policy_set_version", sa.String(length=64), nullable=False),
        sa.Column("analysis_version", sa.String(length=64), nullable=False),
        sa.Column("outcome", sa.String(length=32), nullable=False),
        sa.Column("remediation_action", sa.String(length=48), nullable=False),
        sa.Column("human_escalation_required", sa.Boolean(), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=True),
        sa.Column("deterministic_findings_json", sa.JSON(), nullable=False),
        sa.Column("ai_analysis_json", sa.JSON(), nullable=False),
        sa.Column("invariant_checks_json", sa.JSON(), nullable=False),
        sa.Column("redacted_transcript_json", sa.JSON(), nullable=False),
        sa.Column("replay_input_json", sa.JSON(), nullable=False),
        sa.Column("processing_latency_ms", sa.Float(), nullable=False),
        sa.Column("data_origin", sa.String(length=24), nullable=False),
        sa.Column("previous_hash", sa.String(length=64), nullable=False),
        sa.Column("record_hash", sa.String(length=64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("notes", sa.Text(), nullable=True),
        sa.PrimaryKeyConstraint("audit_id"),
        sa.UniqueConstraint("idempotency_key"),
        sa.UniqueConstraint("sequence_number"),
    )
    op.create_index("ix_audit_created_at_desc", "audit_records", ["created_at"])
    op.create_index("ix_audit_outcome_created", "audit_records", ["outcome", "created_at"])
    op.create_index("ix_audit_agent_created", "audit_records", ["agent_id", "created_at"])
    op.create_index("ix_audit_conversation_id", "audit_records", ["conversation_id"])
    op.create_index("ix_audit_severity", "audit_records", ["severity"])
    op.create_index("ix_audit_data_origin", "audit_records", ["data_origin"])
    op.create_index("ix_audit_escalation", "audit_records", ["human_escalation_required"])


def downgrade() -> None:
    op.drop_index("ix_audit_escalation", table_name="audit_records")
    op.drop_index("ix_audit_data_origin", table_name="audit_records")
    op.drop_index("ix_audit_severity", table_name="audit_records")
    op.drop_index("ix_audit_conversation_id", table_name="audit_records")
    op.drop_index("ix_audit_agent_created", table_name="audit_records")
    op.drop_index("ix_audit_outcome_created", table_name="audit_records")
    op.drop_index("ix_audit_created_at_desc", table_name="audit_records")
    op.drop_table("audit_records")
