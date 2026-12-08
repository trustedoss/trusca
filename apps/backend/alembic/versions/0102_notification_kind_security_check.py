"""notification_kind: security_check

Revision ID: 0102
Revises: 0101
Create Date: 2026-12-08

Kind: schema (one enum label; no data migration)
Forward-only: yes

The security check warnings to group admins are a kind of their own. The label
is added outside a transaction block, as in 0049.
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0102"
down_revision: str | None = "0101"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.get_context().autocommit_block():
        op.execute("ALTER TYPE notification_kind ADD VALUE IF NOT EXISTS 'security_check'")


def downgrade() -> None:
    raise NotImplementedError("downgrade is not supported (forward-only policy)")
