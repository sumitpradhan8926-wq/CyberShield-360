"""Create security alerts."""

from alembic import op
import sqlalchemy as sa

revision = "20261123_0003"
down_revision = "20261123_0002"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "security_alerts",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("user_id", sa.Integer(), nullable=False),
        sa.Column("scan_history_id", sa.Integer(), nullable=True),
        sa.Column("title", sa.String(length=128), nullable=False),
        sa.Column("description", sa.String(length=512), nullable=False),
        sa.Column("source_tool", sa.String(length=32), nullable=False),
        sa.Column("target", sa.String(length=512), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("status", sa.String(length=16), server_default="Unread", nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("resolved_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["scan_history_id"], ["scan_history.id"], ondelete="CASCADE"),
        sa.UniqueConstraint("scan_history_id", name="uq_security_alerts_scan_history"),
    )
    op.create_index("ix_security_alerts_user_id", "security_alerts", ["user_id"])
    op.create_index("ix_security_alerts_scan_history_id", "security_alerts", ["scan_history_id"])
    op.create_index("ix_security_alerts_user_created", "security_alerts", ["user_id", "created_at"])
    op.create_index("ix_security_alerts_user_status", "security_alerts", ["user_id", "status"])
    op.create_index("ix_security_alerts_user_severity", "security_alerts", ["user_id", "severity"])


def downgrade() -> None:
    op.drop_index("ix_security_alerts_user_severity", table_name="security_alerts")
    op.drop_index("ix_security_alerts_user_status", table_name="security_alerts")
    op.drop_index("ix_security_alerts_user_created", table_name="security_alerts")
    op.drop_index("ix_security_alerts_scan_history_id", table_name="security_alerts")
    op.drop_index("ix_security_alerts_user_id", table_name="security_alerts")
    op.drop_table("security_alerts")
