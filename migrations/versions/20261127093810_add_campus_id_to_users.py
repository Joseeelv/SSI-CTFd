"""add campus_id to users

Revision ID: 20261127093810
Revises: f63a9205d72f
Create Date: 2026-11-27T00:00:00.000000

"""
from alembic import op
import sqlalchemy as sa

revision = "20261127093810"
down_revision = "f63a9205d72f"
branch_labels = None
depends_on = None


def _has_unique_campus_id(inspector):
    for constraint in inspector.get_unique_constraints("users"):
        if constraint.get("column_names") == ["campus_id"]:
            return True
    for index in inspector.get_indexes("users"):
        if index.get("unique") and index.get("column_names") == ["campus_id"]:
            return True
    return False


def upgrade():
    bind = op.get_bind()
    inspector = sa.inspect(bind)

    columns = {column["name"] for column in inspector.get_columns("users")}
    if "campus_id" not in columns:
        op.add_column(
            "users",
            sa.Column("campus_id", sa.String(length=30), nullable=True),
        )
        inspector = sa.inspect(bind)

    if not _has_unique_campus_id(inspector):
        op.create_unique_constraint(
            "uq_users_campus_id", "users", ["campus_id"]
        )


def downgrade():
    bind = op.get_bind()
    inspector = sa.inspect(bind)

    if _has_unique_campus_id(inspector):
        op.drop_constraint("uq_users_campus_id", "users", type_="unique")

    columns = {column["name"] for column in inspector.get_columns("users")}
    if "campus_id" in columns:
        op.drop_column("users", "campus_id")
