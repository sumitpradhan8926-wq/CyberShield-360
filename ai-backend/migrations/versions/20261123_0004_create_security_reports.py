"""Create security reports."""

from alembic import op
import sqlalchemy as sa

revision = "20261123_0004"
down_revision = "20261123_0003"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "security_reports",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("user_id", sa.Integer(), nullable=False),
        sa.Column("scan_history_id", sa.Integer(), nullable=False),
        sa.Column("scan_type", sa.String(length=32), nullable=False),
        sa.Column("target", sa.String(length=512), nullable=False),
        sa.Column("risk_score", sa.Integer(), nullable=True),
        sa.Column("risk_level", sa.String(length=32), nullable=True),
        sa.Column("status", sa.String(length=16), server_default="completed", nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["scan_history_id"], ["scan_history.id"], ondelete="CASCADE"),
        sa.UniqueConstraint("scan_history_id", name="uq_security_reports_scan_history"),
    )
    op.create_index("ix_security_reports_user_id", "security_reports", ["user_id"])
    op.create_index("ix_security_reports_scan_history_id", "security_reports", ["scan_history_id"])
    op.create_index("ix_security_reports_user_created", "security_reports", ["user_id", "created_at"])
    op.create_index("ix_security_reports_user_type", "security_reports", ["user_id", "scan_type"])


def downgrade() -> None:
    op.drop_index("ix_security_reports_user_type", table_name="security_reports")
    op.drop_index("ix_security_reports_user_created", table_name="security_reports")
    op.drop_index("ix_security_reports_scan_history_id", table_name="security_reports")
    op.drop_index("ix_security_reports_user_id", table_name="security_reports")
    op.drop_table("security_reports")
