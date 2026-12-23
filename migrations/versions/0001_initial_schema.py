"""Initial PulseOps v2 schema migration (baseline).

Revision ID: 0001_initial_schema
Revises:
Create Date: 2026-12-23
"""

from alembic import op
from sqlalchemy.engine import Connection

from app import models  # noqa: F401
from app.database import Base

revision = "0001_initial_schema"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind: Connection = op.get_bind()
    Base.metadata.create_all(bind=bind)


def downgrade() -> None:
    bind: Connection = op.get_bind()
    Base.metadata.drop_all(bind=bind)
