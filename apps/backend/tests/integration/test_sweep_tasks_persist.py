# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The two sweeps write what they report writing.

Both tasks take an optional caller-owned session, and every test they had used
it. That path is documented not to commit, so the production path, which opens
its own scoped session per batch, had never run under test. It did not commit
either: `sync_session_scope` leaves that to the caller. The sweeps walked the
catalog, counted what they would change, mutated rows in memory, and rolled
everything back at scope exit while returning a summary that said work had
been done.

Nothing could see it. The tasks raised nothing, logged a successful
completion, and reported non-zero counts. Re-running produced the same counts
again, which is what an idempotent sweep looks like from the outside.

These tests call each task with no session, then read the rows back through a
connection of their own. A row that was never committed is invisible to a
second connection, which is the only vantage point from which this failure is
distinguishable from success.
"""

from __future__ import annotations

import os
import uuid
from collections.abc import Iterator

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.orm import Session, sessionmaker

from tests._db_required import migrate_to_head


def _sync_url() -> str:
    """psycopg2, which is what the requirements pin."""
    return os.environ["DATABASE_URL"].replace(
        "postgresql+asyncpg://", "postgresql+psycopg2://"
    )


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture
def session() -> Iterator[Session]:
    """A connection of our own, separate from the one the task uses.

    The separation is the point. Reading through the task's own session would
    see its uncommitted work and the test would pass against the bug.
    """
    engine = create_engine(_sync_url(), future=True)
    factory = sessionmaker(bind=engine, future=True)
    with factory() as s:
        yield s
    engine.dispose()


def test_the_licence_backfill_commits_what_it_counts(session: Session) -> None:
    """Run the sweep on its own sessions, then read the row back on ours."""
    from tasks.license_review_flag_backfill import backfill_license_review_flags

    key = f"TEST-COMMIT-{uuid.uuid4().hex[:8]}"
    # The name has to trip the classifier or nothing is reconciled and the
    # test would pass against a sweep that writes nothing. "Non-Commercial"
    # is one of the tokens classify_review_flag() matches.
    session.execute(
        text(
            "INSERT INTO licenses (spdx_id, name, category, review_flag)"
            " VALUES (:k, :n, 'conditional', NULL)"
        ),
        {"k": key, "n": f"{key} Non-Commercial License"},
    )
    session.commit()

    try:
        summary = backfill_license_review_flags.run(dry_run=False)
        assert summary["updated"] >= 1, "the sweep reported no work at all"

        session.expire_all()
        flag = session.execute(
            text("SELECT review_flag FROM licenses WHERE spdx_id = :k"),
            {"k": key},
        ).scalar_one()

        assert flag == "non_commercial", (
            "the sweep counted this row as updated but the value was never "
            f"committed; a second connection still sees {flag!r}"
        )
    finally:
        session.execute(
            text("DELETE FROM licenses WHERE spdx_id = :k"), {"k": key}
        )
        session.commit()


def test_a_dry_run_of_the_licence_backfill_writes_nothing(
    session: Session,
) -> None:
    """The counting path must stay observably read-only.

    Worth pinning next to the test above: the fix adds a commit on the branch
    the dry run does not take, and a fix that committed on both would look
    identical from the summary alone.
    """
    from tasks.license_review_flag_backfill import backfill_license_review_flags

    key = f"TEST-DRY-{uuid.uuid4().hex[:8]}"
    session.execute(
        text(
            "INSERT INTO licenses (spdx_id, name, category, review_flag)"
            " VALUES (:k, :n, 'conditional', NULL)"
        ),
        {"k": key, "n": f"{key} Non-Commercial License"},
    )
    session.commit()

    try:
        backfill_license_review_flags.run(dry_run=True)

        session.expire_all()
        flag = session.execute(
            text("SELECT review_flag FROM licenses WHERE spdx_id = :k"),
            {"k": key},
        ).scalar_one()

        assert flag is None, "a dry run wrote to the database"
    finally:
        session.execute(
            text("DELETE FROM licenses WHERE spdx_id = :k"), {"k": key}
        )
        session.commit()


def test_the_catalog_refresh_commits_what_it_counts(session: Session) -> None:
    """Same shape for the vulnerability catalog sweep.

    A row is stale here when its references still hold the legacy blob shape.
    The sweep rewrites them in place; the assertion is that the rewrite
    survives into another connection.
    """
    from tasks.vulnerability_catalog_refresh import refresh_stale_catalog_rows

    external_id = f"CVE-9999-{uuid.uuid4().int % 100000:05d}"
    # source != 'trivy' is one of the staleness conditions, and a markdown
    # scalar in references is the shape the sweep rewrites. Seeding both makes
    # the row unambiguously stale without depending on the other conditions.
    session.execute(
        text(
            "INSERT INTO vulnerabilities"
            ' (external_id, source, severity, summary, "references")'
            " VALUES (:e, 'NVD', 'high', :s, CAST(:r AS jsonb))"
        ),
        {
            "e": external_id,
            "s": "seed row for the commit contract",
            "r": '["* [ADVISORY] (https://example.test/a)"]',
        },
    )
    session.commit()

    try:
        summary = refresh_stale_catalog_rows.run(dry_run=False)
        assert summary["scanned"] >= 1

        session.expire_all()
        stored = session.execute(
            text('SELECT "references" FROM vulnerabilities WHERE external_id = :e'),
            {"e": external_id},
        ).scalar_one()

        assert "[ADVISORY]" not in str(stored), (
            "the sweep counted this row as fixed but the rewrite was never "
            "committed; a second connection still sees the legacy blob"
        )
    finally:
        session.execute(
            text("DELETE FROM vulnerabilities WHERE external_id = :e"),
            {"e": external_id},
        )
        session.commit()


def test_the_catalog_refresh_leaves_a_clean_row_alone(session: Session) -> None:
    """A row the matching layer already wrote is scanned and skipped.

    Until the integration suite was split across CI jobs, this branch was only
    reached by rows that other test files happened to leave in the shared
    database. Seeding one stale and one clean row makes both sides of the
    stale check run here, whatever else the database holds.
    """
    from tasks.vulnerability_catalog_refresh import refresh_stale_catalog_rows

    suffix = uuid.uuid4().int % 100000
    stale_id, clean_id = f"CVE-9998-{suffix:05d}", f"CVE-9997-{suffix:05d}"
    rows = [
        (stale_id, "NVD", '["* [ADVISORY] (https://example.test/a)"]'),
        (clean_id, "trivy", '["https://example.test/clean"]'),
    ]
    for external_id, source, refs in rows:
        session.execute(
            text(
                "INSERT INTO vulnerabilities"
                ' (external_id, source, severity, summary, details, "references")'
                " VALUES (:e, :src, 'high', 'summary', 'details', CAST(:r AS jsonb))"
            ),
            {"e": external_id, "src": source, "r": refs},
        )
    session.commit()

    try:
        summary = refresh_stale_catalog_rows.run(dry_run=False)
        # Both seeded rows were scanned, and the clean one was not counted.
        assert summary["scanned"] >= 2
        assert summary["stale"] <= summary["scanned"] - 1

        session.expire_all()
        clean = session.execute(
            text(
                'SELECT source, details, "references" FROM vulnerabilities'
                " WHERE external_id = :e"
            ),
            {"e": clean_id},
        ).one()
        assert tuple(clean) == ("trivy", "details", ["https://example.test/clean"])
    finally:
        session.execute(
            text("DELETE FROM vulnerabilities WHERE external_id IN (:a, :b)"),
            {"a": stale_id, "b": clean_id},
        )
        session.commit()
