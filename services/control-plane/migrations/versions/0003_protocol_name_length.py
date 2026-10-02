"""Support longer protocol names from measured Zeek connection telemetry.

Revision ID: 0003_protocol_name_length
Revises: 0002_worker_lease_token
Create Date: 2026-10-02
"""

from collections.abc import Sequence

from alembic import op
import sqlalchemy as sa


revision: str = "0003_protocol_name_length"
down_revision: str | None = "0002_worker_lease_token"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.alter_column(
        "observations",
        "protocol",
        existing_type=sa.String(length=16),
        type_=sa.String(length=32),
        existing_nullable=False,
    )


def downgrade() -> None:
    op.alter_column(
        "observations",
        "protocol",
        existing_type=sa.String(length=32),
        type_=sa.String(length=16),
        existing_nullable=False,
    )
