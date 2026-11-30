"""Add authentication and per-user ownership.

Revision ID: 20261118_0002
Revises: 20261116_0001
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy import inspect

revision = "20261118_0002"
down_revision = "20261116_0001"
branch_labels = None
depends_on = None


def upgrade():
    bind = op.get_bind()
    inspector = inspect(bind)
    if "users" not in inspector.get_table_names():
        op.create_table(
            "users",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("email", sa.String(length=320), nullable=False),
            sa.Column("password_hash", sa.String(length=255), nullable=False),
            sa.Column("role", sa.String(length=16), nullable=False, server_default="user"),
            sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.text("1")),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("last_login_at", sa.DateTime(timezone=True)),
        )
        op.create_index("ix_users_email", "users", ["email"], unique=True)

    now = "2026-11-18 00:00:00"
    op.execute(sa.text(
        "INSERT INTO users (email, password_hash, role, is_active, created_at) "
        "SELECT 'admin@localhost', 'migration-placeholder', 'admin', 1, :now "
        "WHERE NOT EXISTS (SELECT 1 FROM users WHERE email = 'admin@localhost')"
    ).bindparams(now=now))
    admin_id = bind.execute(sa.text("SELECT id FROM users WHERE email='admin@localhost'")).scalar_one()

    if "refresh_tokens" not in inspect(bind).get_table_names():
        op.create_table(
            "refresh_tokens",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("user_id", sa.Integer(), nullable=False),
            sa.Column("token_hash", sa.String(length=64), nullable=False),
            sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("revoked_at", sa.DateTime(timezone=True)),
            sa.Column("replaced_by_hash", sa.String(length=64)),
            sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="CASCADE"),
        )
        op.create_index("ix_refresh_tokens_user_id", "refresh_tokens", ["user_id"])
        op.create_index("ix_refresh_tokens_token_hash", "refresh_tokens", ["token_hash"], unique=True)

    for table in ("targets", "scans"):
        columns = {column["name"] for column in inspect(bind).get_columns(table)}
        if "user_id" not in columns:
            op.add_column(table, sa.Column("user_id", sa.Integer(), nullable=True))
            op.execute(sa.text(f"UPDATE {table} SET user_id = :admin_id").bindparams(admin_id=admin_id))
            op.create_index(f"ix_{table}_user_id", table, ["user_id"])

    existing_indexes = {index["name"] for index in inspect(bind).get_indexes("targets")}
    if "uq_targets_url" in existing_indexes:
        op.drop_index("uq_targets_url", table_name="targets")
    if "uq_targets_user_url" not in existing_indexes:
        op.create_index("uq_targets_user_url", "targets", ["user_id", "url"], unique=True)


def downgrade():
    op.drop_table("refresh_tokens")
    op.drop_table("users")
