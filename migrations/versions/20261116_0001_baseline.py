"""Create the APIShield database schema.

Revision ID: 20261116_0001
Revises:
"""
from alembic import op
from sqlalchemy import inspect

from backend import models  # noqa: F401
from backend.database import Base

revision = "20261116_0001"
down_revision = None
branch_labels = None
depends_on = None


def upgrade():
    bind = op.get_bind()
    existing_tables = set(inspect(bind).get_table_names())
    for table in Base.metadata.sorted_tables:
        if table.name not in existing_tables:
            table.create(bind=bind)

    inspector = inspect(bind)
    for table in Base.metadata.sorted_tables:
        existing_indexes = {index["name"] for index in inspector.get_indexes(table.name)}
        for index in table.indexes:
            if index.name not in existing_indexes:
                index.create(bind=bind)

    unique_urls = any(
        constraint.get("column_names") == ["url"]
        for constraint in inspect(bind).get_unique_constraints("targets")
    )
    unique_urls = unique_urls or any(
        index.get("unique") and index.get("column_names") == ["url"]
        for index in inspect(bind).get_indexes("targets")
    )
    if not unique_urls:
        op.create_index("uq_targets_url", "targets", ["url"], unique=True)


def downgrade():
    Base.metadata.drop_all(bind=op.get_bind())
