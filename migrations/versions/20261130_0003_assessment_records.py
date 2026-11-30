"""Add structured security assessment records."""

from alembic import op
import sqlalchemy as sa

revision = "20261130_0003"
down_revision = "20261118_0002"
branch_labels = None
depends_on = None


def upgrade():
    connection = op.get_bind()
    inspector = sa.inspect(connection)

    columns = {
        column["name"]: column
        for column in inspector.get_columns("scans")
    }

    if "assessment_records" not in columns:
        op.add_column(
            "scans",
            sa.Column(
                "assessment_records",
                sa.Text(),
                nullable=True
            )
        )
    else:
        existing = columns["assessment_records"]

        if not isinstance(existing["type"], sa.Text):
            raise RuntimeError(
                "Existing assessment_records column has unexpected type"
            )

        if not existing["nullable"]:
            raise RuntimeError(
                "Existing assessment_records column must be nullable"
            )


def downgrade():
    connection = op.get_bind()
    inspector = sa.inspect(connection)

    columns = {
        column["name"]
        for column in inspector.get_columns("scans")
    }

    if "assessment_records" in columns:
        with op.batch_alter_table("scans") as batch:
            batch.drop_column("assessment_records")
