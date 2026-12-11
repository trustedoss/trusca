"""service accounts: move the synthetic addresses to svc.bomlens-portal.internal

Revision ID: 0104
Revises: 0103
Create Date: 2026-12-12

Kind: data (one UPDATE on users; no schema change)
Forward-only: yes
Idempotent: yes

What:
  - A service account's address ends in ``@svc.trusca.internal`` up to 0.26.
    The domain carries the product's old name; 0.27.0 creates addresses under
    ``@svc.bomlens-portal.internal`` and this revision moves the existing
    ones there, keeping the part before the ``@``.

Why:
  - The address is also how a duplicate name is refused: ``users.email`` is
    unique and the address is built from the team and the name. Left on the
    old domain, an existing ``deploy`` account would not collide with a new
    ``deploy`` in the same team, and the team would end up with two.

Notes:
  - Only rows with ``is_service_account`` are touched. A person who signed up
    with an address under that domain is not a service account and keeps it.
  - A row is skipped when its new address is already taken, which only a
    hand-made row could cause; it stays on the old domain and still refuses
    a duplicate under the old address.
  - Audit rows keep the address they recorded. ``audit_logs`` is append-only
    and the history it holds is not rewritten.
  - Running it again changes nothing: no row is left on the old domain that
    could be moved.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.engine import Connection

from alembic import op

revision: str = "0104"
down_revision: str | None = "0103"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

OLD_DOMAIN = "svc.trusca.internal"
NEW_DOMAIN = "svc.bomlens-portal.internal"

_MOVE = sa.text(
    """
    UPDATE users AS u
       SET email = split_part(u.email::text, '@', 1) || '@' || :new_domain
     WHERE u.is_service_account
       AND lower(split_part(u.email::text, '@', 2)) = :old_domain
       AND NOT EXISTS (
             SELECT 1 FROM users AS taken
              WHERE taken.email = split_part(u.email::text, '@', 1) || '@' || :new_domain
           )
    """
)


def move_service_account_addresses(connection: Connection) -> int:
    """Move every service-account address on the old domain; the rows moved."""
    result = connection.execute(_MOVE, {"old_domain": OLD_DOMAIN, "new_domain": NEW_DOMAIN})
    return int(result.rowcount or 0)


def upgrade() -> None:
    move_service_account_addresses(op.get_bind())


def downgrade() -> None:
    raise NotImplementedError("downgrade is not supported (forward-only policy)")
