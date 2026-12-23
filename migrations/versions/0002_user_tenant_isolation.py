"""Add allowed_apps_json column to users for tenant isolation.

Revision ID: 0002_user_tenant_isolation
Revises: 0001_initial_schema
Create Date: 2026-12-23
"""

import sqlalchemy as sa
from alembic import op

revision = "0002_user_tenant_isolation"
down_revision = "0001_initial_schema"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    cols = {c["name"] for c in inspector.get_columns("users")}
    if "allowed_apps_json" not in cols:
        with op.batch_alter_table("users") as batch_op:
            batch_op.add_column(
                sa.Column("allowed_apps_json", sa.Text(), nullable=False, server_default="[]")
            )


def downgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    cols = {c["name"] for c in inspector.get_columns("users")}
    if "allowed_apps_json" in cols:
        with op.batch_alter_table("users") as batch_op:
            batch_op.drop_column("allowed_apps_json")
