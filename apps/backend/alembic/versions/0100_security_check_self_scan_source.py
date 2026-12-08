"""security_check_runs: neutral value for the portal's own scans, one run per scan

Revision ID: 0100
Revises: 0099
Create Date: 2026-12-08

Phase: DevSecOps stage 1a, step P1-4
Kind: schema (three CHECKs replaced, one index replaced)
Forward-only: yes

What:
  - ``source`` and ``baseline_ineligible_reasons``: ``trusca_scan`` becomes
    ``self_scan``.
  - The CHECK that ties ``scan_id`` to that source is renamed with it.
  - The index on ``scan_id`` becomes a partial UNIQUE index.

Why:
  - The value is a public identifier and must not carry the product name.
  - The success hook and the upgrade step can both reach one scan. The index
    makes the second write a no-op.

Notes:
  - No backfill. Nothing in a released version writes the old value, so the new
    CHECKs validate. A database that holds one fails here, loudly.
  - The records for existing scans are data, written by
    ``scripts.backfill_self_scan_runs``.
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0100"
down_revision: str | None = "0099"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TABLE = "security_check_runs"

_RUN_SOURCES = ("sarif_upload", "self_scan")
_INELIGIBLE_REASONS = (
    "jwt_upload",
    "not_designated_key",
    "designation_invalid",
    "pull_request_trigger",
    "self_scan",
    "processing_failed",
    "tool_execution_failed",
    "truncated",
    "results_missing",
)


def upgrade() -> None:
    sources = ", ".join(f"'{value}'" for value in _RUN_SOURCES)
    reasons = ",".join(f'"{value}"' for value in _INELIGIBLE_REASONS)

    op.drop_constraint("ck_security_check_runs_source", _TABLE, type_="check")
    op.create_check_constraint("ck_security_check_runs_source", _TABLE, f"source IN ({sources})")

    op.drop_constraint("ck_security_check_runs_scan_only_for_trusca_scan", _TABLE, type_="check")
    op.create_check_constraint(
        "ck_security_check_runs_scan_only_for_self_scan",
        _TABLE,
        "scan_id IS NULL OR source = 'self_scan'",
    )

    op.drop_constraint("ck_security_check_runs_ineligible_reasons", _TABLE, type_="check")
    op.create_check_constraint(
        "ck_security_check_runs_ineligible_reasons",
        _TABLE,
        "jsonb_typeof(baseline_ineligible_reasons) = 'array' AND "
        f"baseline_ineligible_reasons <@ '[{reasons}]'::jsonb",
    )

    op.drop_index("ix_security_check_runs_scan_id", table_name=_TABLE)
    op.create_index(
        "uq_security_check_runs_scan_id",
        _TABLE,
        ["scan_id"],
        unique=True,
        postgresql_where=sa.text("scan_id IS NOT NULL"),
    )


def downgrade() -> None:
    raise NotImplementedError("0100 is forward-only")
