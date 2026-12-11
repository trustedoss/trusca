"""audit_logs scrub flag: rename the session setting to bomlens_portal.audit_scrub

Revision ID: 0103
Revises: 0102
Create Date: 2026-12-12

Kind: schema (two function bodies replaced; no table change, no data)
Forward-only: yes

What:
  - ``audit_logs_prevent_mutation()`` and ``audit_logs_scrub_pii(uuid)`` read
    and set ``bomlens_portal.audit_scrub`` instead of ``trusca.audit_scrub``,
    the product's name before 0.27.0.

Why:
  - The setting name is an operational identifier and carries the old product
    name. Nothing outside these two functions sets or reads it.

Notes:
  - Both bodies are replaced in this one transaction, so there is no moment in
    which the scrub function sets one name and the trigger reads the other.
  - The flag is transaction-local (``set_config(..., true)``) and only the
    scrub function sets it, so no session carries the old name across the
    upgrade. The old name is not honoured afterwards: it was never a public
    interface, and honouring both would widen the one exception the
    append-only trigger has.
  - The bodies are 0088's trigger and 0080's scrub function verbatim apart
    from the setting name, including the pinned ``search_path`` that ends in
    ``pg_temp``. ``CREATE OR REPLACE`` keeps each function's owner and
    privileges; the REVOKE from PUBLIC on the scrub function is repeated so
    this revision states the rule it relies on.
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0103"
down_revision: str | None = "0102"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


# 0088's body with the flag renamed.
_AUDIT_TRIGGER_FUNCTION = """
CREATE OR REPLACE FUNCTION audit_logs_prevent_mutation()
RETURNS TRIGGER AS $$
BEGIN
  IF TG_OP = 'TRUNCATE' OR TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'audit_logs is append-only (TG_OP=%)', TG_OP
      USING ERRCODE = '23000';
  END IF;

  -- TG_OP = 'UPDATE' from here on.

  -- ER32 exception (0080). A user anonymisation must clear the subject's
  -- client details from their own audit rows, and both live inside the
  -- immutable set below. Only the flag's name changes here (0103); the role
  -- check and the subtraction below are 0088's, unchanged.
  IF current_setting('bomlens_portal.audit_scrub', true) = 'on'
     AND pg_has_role(current_user,
                     (SELECT relowner FROM pg_class
                       WHERE oid = 'public.audit_logs'::regclass), 'MEMBER')
     AND NEW.ip IS NULL AND NEW.user_agent IS NULL
     AND to_jsonb(OLD) - 'ip' - 'user_agent'
         IS NOT DISTINCT FROM
         to_jsonb(NEW) - 'ip' - 'user_agent'
  THEN
    RETURN NEW;
  END IF;

  -- Strict: every column is immutable except the two FK columns handled
  -- below, which Postgres itself rewrites on a parent delete. Stated by
  -- subtraction: a list of columns to protect is correct on the day it is
  -- written and unprotected the day somebody adds a column.
  IF to_jsonb(OLD) - 'actor_user_id' - 'group_id'
     IS DISTINCT FROM
     to_jsonb(NEW) - 'actor_user_id' - 'group_id'
  THEN
    RAISE EXCEPTION 'audit_logs is append-only (TG_OP=UPDATE on content column)'
      USING ERRCODE = '23000',
            HINT = 'This guard covers every column, including ones added '
                   'after it was written, so a new column is immutable by '
                   'default. If a column genuinely needs to be updatable, '
                   'that is a decision to make in a migration that amends '
                   'this trigger, not a bug in the calling code.';
  END IF;

  -- actor_user_id and group_id (renamed from team_id by this migration) are
  -- FK columns with ON DELETE SET NULL on their parent tables. When a User
  -- or Group row is removed, Postgres propagates the cascade by UPDATEing
  -- referencing audit_logs rows to NULL their FK column. Allow that exact
  -- transition (any to NULL) but refuse any other change: rotating to a
  -- different non-NULL id would be a framing attack.
  IF NEW.actor_user_id IS NOT NULL
     AND OLD.actor_user_id IS DISTINCT FROM NEW.actor_user_id
  THEN
    RAISE EXCEPTION 'audit_logs is append-only (TG_OP=UPDATE on actor_user_id pin)'
      USING ERRCODE = '23000';
  END IF;
  IF NEW.group_id IS NOT NULL
     AND OLD.group_id IS DISTINCT FROM NEW.group_id
  THEN
    RAISE EXCEPTION 'audit_logs is append-only (TG_OP=UPDATE on group_id pin)'
      USING ERRCODE = '23000';
  END IF;

  RETURN NEW;
END;
$$ LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp;
""".strip()


# 0080's body with the flag renamed. SECURITY DEFINER, schema-qualified
# tables and a search_path ending in pg_temp, for the reasons 0080 gives.
_SCRUB_FUNCTION = """
CREATE OR REPLACE FUNCTION audit_logs_scrub_pii(target_actor uuid)
RETURNS integer AS $$
DECLARE
  touched integer;
  approved integer;
BEGIN
  IF target_actor IS NULL THEN
    RAISE EXCEPTION 'audit_logs_scrub_pii requires an actor id'
      USING ERRCODE = '22004';
  END IF;

  -- The function checks the authorisation itself rather than trusting its
  -- caller to have done so. Without this, holding EXECUTE would BE the
  -- authorisation: anyone who could call it could erase any user's client
  -- details, and the two-person approval in front of it would be a formality
  -- the database never checked.
  SELECT count(*) INTO approved
    FROM public.user_anonymisation_requests
   WHERE subject_user_id = target_actor
     -- 'approved' only. Including 'executed' would leave the door open for
     -- good: after one erasure, any audit row that ever appeared for that
     -- subject could be scrubbed again with no new decision by anyone. The
     -- operator command scrubs before it marks the request executed, so the
     -- narrower condition is the one it actually needs.
     AND state = 'approved'
     AND approved_by_user_id IS NOT NULL;

  IF approved = 0 THEN
    RAISE EXCEPTION
      'audit_logs_scrub_pii: no approved anonymisation request for %',
      target_actor
      USING ERRCODE = '42501';
  END IF;

  PERFORM set_config('bomlens_portal.audit_scrub', 'on', true);

  UPDATE public.audit_logs
     SET ip = NULL, user_agent = NULL
   WHERE actor_user_id = target_actor
     AND (ip IS NOT NULL OR user_agent IS NOT NULL);
  GET DIAGNOSTICS touched = ROW_COUNT;

  -- Off again inside the same transaction, so nothing after this call in the
  -- same statement batch inherits the exception.
  PERFORM set_config('bomlens_portal.audit_scrub', 'off', true);
  RETURN touched;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER
   SET search_path = pg_catalog, public, pg_temp;
""".strip()


def upgrade() -> None:
    op.execute(_AUDIT_TRIGGER_FUNCTION)
    op.execute(_SCRUB_FUNCTION)
    # CREATE OR REPLACE keeps the privileges 0080 set; stated again so the
    # rule does not depend on that.
    op.execute("REVOKE ALL ON FUNCTION audit_logs_scrub_pii(uuid) FROM PUBLIC;")


def downgrade() -> None:
    raise NotImplementedError("downgrade is not supported (forward-only policy)")
