"""security_check read API: revoke note on baseline keys, run history index

Revision ID: 0101
Revises: 0100
Create Date: 2026-12-08

Phase: DevSecOps stage 1a, step P1-5a
Kind: schema (one nullable column, one CHECK, one index; no data migration)
Forward-only: yes

What:
  - ``project_security_check_baseline_keys.revoke_note``: the free-text reason
    a person gives when revoking a designation. Nullable, so existing rows and
    the automatic revocations (``replaced``, ``key_narrowed_read_only``) need
    nothing. A CHECK keeps it empty on a row that is not revoked.
  - ``ix_security_check_runs_project_received``: ``(project_id, received_at
    DESC, id DESC)``. The run history lists a project's runs newest first and
    pages by keyset on that pair. The existing verdict-unit index leads with
    ``check_type``, so it cannot serve a history that is not filtered by gate.

Why:
  - Revoking a baseline key changes what counts as evidence, so the person who
    does it has to say why (plan, stage 1 API table). ``revoke_reason`` is a
    closed vocabulary and cannot hold that.
  - Without the index the history sorts every run of the project per request.

Locking:
  - Adding a nullable column and a CHECK on a table of a few rows (one per
    designation). The index is built on ``security_check_runs``, which holds
    only the self-scan rows written since 0.24.0 on every installation.
"""

from __future__ import annotations

import sqlalchemy as sa

from alembic import op

revision = "0101"
down_revision = "0100"
branch_labels = None
depends_on = None

_KEYS = "project_security_check_baseline_keys"


def upgrade() -> None:
    op.add_column(_KEYS, sa.Column("revoke_note", sa.String(500), nullable=True))
    op.create_check_constraint(
        "ck_project_security_check_baseline_keys_revoke_note",
        _KEYS,
        "revoke_note IS NULL OR (revoked_at IS NOT NULL AND btrim(revoke_note) <> '')",
    )
    op.create_index(
        "ix_security_check_runs_project_received",
        "security_check_runs",
        ["project_id", sa.text("received_at DESC"), sa.text("id DESC")],
    )


def downgrade() -> None:
    raise NotImplementedError("0101 is forward-only")
