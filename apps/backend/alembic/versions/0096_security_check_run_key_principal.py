"""security_check_runs: scope run_key idempotency to the uploader

Revision ID: 0096
Revises: 0095
Create Date: 2026-11-29

Phase: DevSecOps stage 1a, step P1-3a
Kind: schema (one nullable column, one CHECK, one index replaced, one trigger)
Forward-only: yes

What:
  - ``security_check_runs.run_key_principal``: UUID, deliberately WITHOUT a
    foreign key. It holds the API key id for a key upload and the user id for
    a JWT upload.
  - CHECK: a row with a ``run_key`` has a ``run_key_principal``.
  - The partial unique index ``uq_security_check_runs_run_key`` on
    ``(project_id, check_type, run_key)`` is replaced by one on
    ``(project_id, check_type, run_key_principal, run_key)``.
  - A trigger refuses to change ``run_key_principal`` after the INSERT.

Why:
  - With the key scoped to project and gate only, anyone who could upload and
    could predict another pipeline's ``run_key`` could claim it first. The
    other pipeline then got 409, or was answered with a run that was not
    baseline evidence.
  - No foreign key, and not ``coalesce(api_key_id, uploaded_by_user_id)``:
    both of those columns are ``ON DELETE SET NULL``. Deleting a key would
    move its runs to another principal, and two NULLs would never collide.
  - Not the baseline designation: it changes when a key is rotated, designated
    or revoked, and most uploads have none.
  - ``trusca_scan`` rows keep NULL. The self-scan link creates one row per
    finished scan, identified by ``scan_id``; no caller resends it, so it has
    no ``run_key`` and nothing to scope.

Notes:
  - No backfill. Nothing has written this table in a released version: 0095
    only created it, and the upload route that writes ``run_key`` is not
    registered. The CHECK therefore validates an empty table. A database where
    unreleased code stored a ``run_key`` fails here, loudly.
  - The column needs no GRANT: privileges on ``security_check_runs`` are
    table-level (0095).
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0096"
down_revision: str | None = "0095"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TABLE = "security_check_runs"
_OLD_INDEX = "uq_security_check_runs_run_key"
_NEW_INDEX = "uq_security_check_runs_run_key_principal"

# The function reads no table, and the search_path is pinned with pg_temp last
# so a temporary object cannot shadow anything it names.
_CREATE_FUNCTION = """
CREATE FUNCTION security_check_runs_keep_run_key_principal()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    RAISE EXCEPTION 'security_check_runs.run_key_principal cannot be changed'
        USING ERRCODE = 'check_violation',
              CONSTRAINT = 'tr_security_check_runs_run_key_principal_immutable';
END
$$
"""

_CREATE_TRIGGER = """
CREATE TRIGGER tr_security_check_runs_run_key_principal_immutable
BEFORE UPDATE OF run_key_principal ON security_check_runs
FOR EACH ROW
WHEN (OLD.run_key_principal IS DISTINCT FROM NEW.run_key_principal)
EXECUTE FUNCTION security_check_runs_keep_run_key_principal()
"""


def upgrade() -> None:
    op.add_column(_TABLE, sa.Column("run_key_principal", sa.UUID(as_uuid=True), nullable=True))
    op.create_check_constraint(
        "ck_security_check_runs_run_key_has_principal",
        _TABLE,
        "run_key IS NULL OR run_key_principal IS NOT NULL",
    )
    op.drop_index(_OLD_INDEX, table_name=_TABLE)
    op.create_index(
        _NEW_INDEX,
        _TABLE,
        ["project_id", "check_type", "run_key_principal", "run_key"],
        unique=True,
        postgresql_where=sa.text("run_key IS NOT NULL"),
    )
    op.execute(_CREATE_FUNCTION)
    op.execute(_CREATE_TRIGGER)


def downgrade() -> None:
    raise NotImplementedError("0096 is forward-only")
