"""0103 and 0104: the 0.27.0 rename of identifiers that live in the database.

0103 renames the session setting the audit trigger's one exception reads. A
rename that reached only one of the two functions would break user
anonymisation outright (the scrub sets a flag the trigger never reads), or
leave the old name working; both directions are run here as the table owner,
the only role the exception admits.

0104 moves service-account addresses to the new domain. It runs the
revision's own function against real rows, twice, because the second run is
the idempotency claim.
"""

from __future__ import annotations

import importlib.util
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from pathlib import Path
from types import ModuleType

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError, IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from services.service_account_service import SERVICE_ACCOUNT_EMAIL_DOMAIN, _address_for
from tests._db_required import migrate_to_head, require_database_url
from tests._helpers import make_user

pytestmark = pytest.mark.integration

_VERSIONS = Path(__file__).resolve().parents[2] / "alembic" / "versions"


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture
async def session() -> AsyncIterator[AsyncSession]:
    engine = create_async_engine(require_database_url(), future=True)
    factory = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)
    async with factory() as s:
        yield s
    await engine.dispose()


def _load(filename: str) -> ModuleType:
    # By path: ``alembic.versions`` is not importable as a package name.
    spec = importlib.util.spec_from_file_location(f"migration_{filename[:4]}", _VERSIONS / filename)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# --------------------------------------------------------------------------
# 0103
# --------------------------------------------------------------------------


@pytest.mark.parametrize("function", ["audit_logs_prevent_mutation", "audit_logs_scrub_pii"])
async def test_both_functions_name_only_the_new_setting(
    session: AsyncSession, function: str
) -> None:
    body = (
        await session.execute(
            text("SELECT pg_get_functiondef(p.oid) FROM pg_proc p WHERE p.proname = :f"),
            {"f": function},
        )
    ).scalar_one()
    assert "bomlens_portal.audit_scrub" in body
    assert "trusca." not in body
    # The pinned path survives the replacement, pg_temp last (0080).
    assert "search_path TO 'pg_catalog', 'public', 'pg_temp'" in body


async def _audit_row(session: AsyncSession, actor_id: uuid.UUID) -> uuid.UUID:
    row_id = uuid.uuid4()
    await session.execute(
        text(
            "INSERT INTO audit_logs (id, created_at, actor_user_id, action, target_table, "
            " target_id, diff, ip, user_agent) "
            "VALUES (:id, :ts, :actor, 'update', 'users', :target, '{}'::jsonb, "
            " '198.51.100.9', 'curl/8')"
        ),
        {"id": row_id, "ts": datetime.now(UTC), "actor": actor_id, "target": str(actor_id)},
    )
    await session.commit()
    return row_id


async def _scrub_with(session: AsyncSession, setting: str, row_id: uuid.UUID) -> None:
    await session.execute(text("SELECT set_config(:s, 'on', true)"), {"s": setting})
    await session.execute(
        text("UPDATE audit_logs SET ip = NULL, user_agent = NULL WHERE id = :id"),
        {"id": row_id},
    )


async def _is_owner(session: AsyncSession) -> bool:
    return bool(
        (
            await session.execute(
                text(
                    "SELECT pg_has_role(current_user, (SELECT relowner FROM pg_class "
                    "WHERE oid = 'public.audit_logs'::regclass), 'MEMBER')"
                )
            )
        ).scalar_one()
    )


async def test_the_old_setting_name_no_longer_opens_the_exception(
    session: AsyncSession,
) -> None:
    if not await _is_owner(session):
        pytest.skip("the exception admits only the table owner; this DSN is not it")
    actor = await make_user(session)
    row_id = await _audit_row(session, actor.id)

    with pytest.raises((IntegrityError, DBAPIError)) as excinfo:
        await _scrub_with(session, "trusca.audit_scrub", row_id)
    assert "append-only" in str(excinfo.value)
    await session.rollback()

    # The refusal above is the old name's, not some other guard's: the same
    # statement under the new name goes through.
    await _scrub_with(session, "bomlens_portal.audit_scrub", row_id)
    ip, agent = (
        await session.execute(
            text("SELECT ip, user_agent FROM audit_logs WHERE id = :id"), {"id": row_id}
        )
    ).one()
    assert (ip, agent) == (None, None)
    await session.rollback()


# --------------------------------------------------------------------------
# 0104
# --------------------------------------------------------------------------


async def _service_account(session: AsyncSession, email: str) -> uuid.UUID:
    user = await make_user(session, email=email)
    await session.execute(
        text("UPDATE users SET is_service_account = true WHERE id = :id"), {"id": user.id}
    )
    await session.commit()
    return user.id


async def _email(session: AsyncSession, user_id: uuid.UUID) -> str:
    return str(
        (
            await session.execute(text("SELECT email FROM users WHERE id = :id"), {"id": user_id})
        ).scalar_one()
    )


async def test_service_account_addresses_move_to_the_new_domain_once(
    session: AsyncSession,
) -> None:
    migration = _load("0104_service_account_email_domain.py")
    assert migration.NEW_DOMAIN == SERVICE_ACCOUNT_EMAIL_DOMAIN
    team_id = uuid.uuid4()
    local = f"deploy-{uuid.uuid4().hex[:8]}"
    old_address = f"{local}.{team_id.hex[:12]}@svc.trusca.internal"
    account = await _service_account(session, old_address)
    # A person whose address happens to be under that domain is not touched.
    person = await make_user(session, email=f"person-{uuid.uuid4().hex[:8]}@svc.trusca.internal")

    connection = await session.connection()
    moved = await connection.run_sync(migration.move_service_account_addresses)
    await session.commit()

    assert moved >= 1
    new_address = await _email(session, account)
    # The address the service builds for the same name and team, so a second
    # ``deploy`` in that team still collides with the migrated one.
    assert new_address == _address_for(local, team_id)
    assert await _email(session, person.id) == person.email

    connection = await session.connection()
    assert await connection.run_sync(migration.move_service_account_addresses) == 0
    await session.commit()
    assert await _email(session, account) == new_address


async def test_a_taken_new_address_leaves_the_row_where_it_was(session: AsyncSession) -> None:
    migration = _load("0104_service_account_email_domain.py")
    local = f"clash-{uuid.uuid4().hex[:8]}.0123456789ab"
    old = await _service_account(session, f"{local}@svc.trusca.internal")
    taken = await _service_account(session, f"{local}@{SERVICE_ACCOUNT_EMAIL_DOMAIN}")

    connection = await session.connection()
    await connection.run_sync(migration.move_service_account_addresses)
    await session.commit()

    assert await _email(session, old) == f"{local}@svc.trusca.internal"
    assert await _email(session, taken) == f"{local}@{SERVICE_ACCOUNT_EMAIL_DOMAIN}"


async def test_only_the_old_domain_is_moved(session: AsyncSession) -> None:
    """The domain filter on its own. A second run already moves nothing for a
    second reason (the new address is the row's own, so it counts as taken),
    which hides a filter that matches too much; this row is on neither domain
    and has no clash, so only the filter keeps it in place."""
    migration = _load("0104_service_account_email_domain.py")
    elsewhere = f"other-{uuid.uuid4().hex[:8]}.0123456789ab@svc.example.internal"
    account = await _service_account(session, elsewhere)

    connection = await session.connection()
    await connection.run_sync(migration.move_service_account_addresses)
    await session.commit()

    assert await _email(session, account) == elsewhere
