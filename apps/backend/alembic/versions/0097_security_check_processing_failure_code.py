"""security_check_runs: machine-readable cause of a failed run

Revision ID: 0097
Revises: 0096
Create Date: 2026-11-30

Phase: DevSecOps stage 1a, step P1-3b
Kind: schema (one nullable column, two CHECKs)
Forward-only: yes

What:
  - ``security_check_runs.processing_failure_code``: VARCHAR(32), nullable.
  - CHECK: NULL or one of the codes below.
  - CHECK: set exactly when ``processing_status`` is ``failed``.

Why:
  - Resending the same ``run_key`` with the same document queues a failed run
    again only when the server was at fault. ``processing_error`` is text for
    people and nothing may be inferred from it.

Notes:
  - No backfill. Nothing has set a run to ``failed`` in a released version:
    no processing step existed and the upload route is not registered. The
    second CHECK therefore validates a table without failed rows. A database
    where unreleased code stored one fails here, loudly.
  - The column needs no GRANT: privileges on ``security_check_runs`` are
    table-level (0095).
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0097"
down_revision: str | None = "0096"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TABLE = "security_check_runs"

#: Frozen here; ``models.security_check_vocab.PROCESSING_FAILURE_CODE_VALUES``
#: is held equal by a contract test. A new value needs a new revision.
_FAILURE_CODES: tuple[str, ...] = (
    "original_missing",
    "original_corrupt",
    "storage_error",
    "database_error",
    "attempts_exhausted",
    "internal_error",
    "document_invalid",
    "processing_time_limit",
)


def upgrade() -> None:
    op.add_column(_TABLE, sa.Column("processing_failure_code", sa.String(32), nullable=True))
    listed = ", ".join(f"'{code}'" for code in _FAILURE_CODES)
    op.create_check_constraint(
        "ck_security_check_runs_processing_failure_code",
        _TABLE,
        f"processing_failure_code IS NULL OR processing_failure_code IN ({listed})",
    )
    op.create_check_constraint(
        "ck_security_check_runs_failure_code_iff_failed",
        _TABLE,
        "(processing_status = 'failed') = (processing_failure_code IS NOT NULL)",
    )


def downgrade() -> None:
    raise NotImplementedError("0097 is forward-only")
