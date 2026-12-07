"""security_check_runs: SHA-256 of the cleaned copy

Revision ID: 0098
Revises: 0097
Create Date: 2026-12-08

Phase: DevSecOps stage 1a, step P1-3c
Kind: schema (one nullable column, two CHECKs)
Forward-only: yes

What:
  - ``security_check_runs.cleaned_document_sha256``: VARCHAR(64), nullable.
  - CHECK: NULL or 64 lowercase hex characters.
  - CHECK: set exactly when ``document_path`` is.

Why:
  - A reader of the cleaned copy verifies that the file is the one the worker
    wrote.

Notes:
  - No backfill. The upload route is not registered, so no released version has
    stored a ``document_path``. A database where unreleased code did fails
    here, loudly.
  - The column needs no GRANT: privileges on ``security_check_runs`` are
    table-level (0095).
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0098"
down_revision: str | None = "0097"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TABLE = "security_check_runs"


def upgrade() -> None:
    op.add_column(_TABLE, sa.Column("cleaned_document_sha256", sa.String(64), nullable=True))
    op.create_check_constraint(
        "ck_security_check_runs_cleaned_document_sha256",
        _TABLE,
        "cleaned_document_sha256 IS NULL OR cleaned_document_sha256 ~ '^[0-9a-f]{64}$'",
    )
    op.create_check_constraint(
        "ck_security_check_runs_cleaned_copy_has_sha256",
        _TABLE,
        "(document_path IS NULL) = (cleaned_document_sha256 IS NULL)",
    )


def downgrade() -> None:
    raise NotImplementedError("0098 is forward-only")
