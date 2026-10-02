"""Fence stale worker attempts with a per-claim lease token.

Revision ID: 0002_worker_lease_token
Revises: 0001_durable_core
Create Date: 2026-10-02
"""

from collections.abc import Sequence

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql


revision: str = "0002_worker_lease_token"
down_revision: str | None = "0001_durable_core"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "processing_jobs",
        sa.Column("lease_token", postgresql.UUID(as_uuid=True), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("processing_jobs", "lease_token")
