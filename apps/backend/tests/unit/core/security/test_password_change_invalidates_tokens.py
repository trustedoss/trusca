# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Changing a password ends the sessions that were already open.

It did not. Access tokens are verified by signature, expiry and a lookup of the
subject; nothing in that path consulted the password, so a token minted before
a change kept working until it expired on its own. Refresh tokens were already
revoked on a reset, which stopped renewal but not the token the holder had.

Changing a password is what somebody does when they believe a credential has
leaked. Thirty minutes of continued access is the wrong answer to that.
"""

from __future__ import annotations

import time
import uuid
from datetime import UTC, datetime, timedelta

import pytest

from core.security import password_change_invalidates, set_password


class _User:
    """Stands in for the ORM row.

    Carries an ``id`` because `set_password` also drops the cached principal
    for that user: the permission cache is keyed by user, so an entry warmed
    before the change would otherwise keep serving the tokens the change is
    meant to refuse.
    """

    def __init__(self) -> None:
        self.id = uuid.uuid4()
        self.hashed_password = "old-hash"
        self.password_changed_at: datetime | None = None


# ---------------------------------------------------------------------------
# The predicate
# ---------------------------------------------------------------------------


def test_a_token_issued_before_the_change_is_refused() -> None:
    changed = datetime.now(UTC)
    issued = int((changed - timedelta(minutes=5)).timestamp())

    assert password_change_invalidates(issued, changed) is True


def test_a_token_issued_after_the_change_is_kept() -> None:
    changed = datetime.now(UTC)
    issued = int((changed + timedelta(seconds=1)).timestamp())

    assert password_change_invalidates(issued, changed) is False


def test_a_token_issued_in_the_same_second_is_refused() -> None:
    """The rounding direction, and it is not a coin flip.

    `iat` is whole seconds and the column keeps microseconds, so one of them
    has to give. Keeping the same-second token was the first choice, to avoid
    logging out whoever had just changed their password. Nobody is in that
    position: `/auth/reset-password` answers 204 with no tokens and sends the
    user back to sign in.

    The window was reachable on purpose, though. `/auth/refresh` mints a token
    with `iat = now` on every call, so an attacker holding a stolen refresh
    cookie and polling it lands one inside the change's own second most of the
    time, and it then outlives the reset for its full lifetime.
    """
    changed = datetime(2026, 9, 3, 12, 0, 0, 500_000, tzinfo=UTC)
    same_second = int(datetime(2026, 9, 3, 12, 0, 0, tzinfo=UTC).timestamp())

    assert password_change_invalidates(same_second, changed) is True


def test_the_second_before_the_change_is_refused() -> None:
    """The other half of the boundary: one second earlier must die."""
    changed = datetime(2026, 9, 3, 12, 0, 0, 500_000, tzinfo=UTC)
    one_second_earlier = int(datetime(2026, 9, 3, 11, 59, 59, tzinfo=UTC).timestamp())

    assert password_change_invalidates(one_second_earlier, changed) is True


@pytest.mark.parametrize(
    ("issued", "changed", "why"),
    [
        (None, datetime.now(UTC), "a token with no iat"),
        (int(datetime.now(UTC).timestamp()), None, "a user who never changed it"),
        (None, None, "neither"),
    ],
)
def test_missing_information_never_invalidates(
    issued: int | None, changed: datetime | None, why: str
) -> None:
    """NULL is not a licence to log people out.

    Existing rows carry NULL because migration 0077 deliberately did not
    backfill: stamping the deployment time would have ended every session on a
    running deployment at upgrade.
    """
    assert password_change_invalidates(issued, changed) is False, why


# ---------------------------------------------------------------------------
# The choke point
# ---------------------------------------------------------------------------


def test_setting_a_password_stamps_the_time() -> None:
    user = _User()
    before = datetime.now(UTC)

    set_password(user, "a new passphrase for the account")

    assert user.hashed_password != "old-hash"
    assert user.password_changed_at is not None
    assert user.password_changed_at >= before


def test_a_token_minted_before_that_call_is_then_refused() -> None:
    """End to end through the two pieces, which is the behaviour that matters."""
    issued = int((datetime.now(UTC) - timedelta(seconds=30)).timestamp())
    user = _User()

    assert password_change_invalidates(issued, user.password_changed_at) is False
    set_password(user, "a new passphrase for the account")
    assert password_change_invalidates(issued, user.password_changed_at) is True


def test_a_naive_timestamp_is_read_as_utc() -> None:
    """A naive value would otherwise be read in the process timezone.

    East of UTC that yields a smaller epoch, which skips refusals: the
    fail-open direction. asyncpg returns aware values for timestamptz, so this
    is defence in depth rather than an observed failure, and it matches how
    `auth_service` handles refresh-token expiry.
    """
    aware = datetime(2026, 9, 3, 12, 0, 0, tzinfo=UTC)
    naive = aware.replace(tzinfo=None)
    earlier = int((aware - timedelta(minutes=1)).timestamp())

    assert password_change_invalidates(earlier, naive) is True
    assert password_change_invalidates(earlier, aware) is True


def test_a_token_without_iat_is_rejected_before_this_check() -> None:
    """`decode_token` requires `iat`, so the None branch is unreachable in prod.

    Asserted because the None branch fails open: if the requirement were ever
    dropped, a token with the claim stripped would sail past the password
    check rather than being refused.
    """
    import jwt
    import pytest as _pytest

    from core.config import secret_key
    from core.security import JWT_ALGORITHM, TOKEN_TYPE_ACCESS, decode_token

    # Carries `exp`, so the missing `iat` is the only reason to refuse it.
    no_iat = jwt.encode(
        {
            "sub": "11111111-1111-1111-1111-111111111111",
            "type": TOKEN_TYPE_ACCESS,
            "exp": int(time.time()) + 60,
        },
        secret_key(),
        algorithm=JWT_ALGORITHM,
    )

    with _pytest.raises(jwt.MissingRequiredClaimError) as info:
        decode_token(no_iat, expected_type=TOKEN_TYPE_ACCESS)
    assert info.value.claim == "iat"




def test_the_credential_boundary_consults_both_timestamps() -> None:
    """Either credential moving refuses a token minted before it.

    Asserted one side at a time. A version that read only the password half
    passes every test built from a user whose password also changed, and the
    half that gets dropped is the newer one -- which is what happened: the
    column was written by two services and read by nothing.
    """
    from core.security import credential_change_invalidates

    issued = 1_700_000_000
    before = datetime.fromtimestamp(issued - 5, tz=UTC)
    after = datetime.fromtimestamp(issued + 5, tz=UTC)

    # Neither moved after the token was minted.
    assert (
        credential_change_invalidates(
            issued, password_changed_at=before, mfa_changed_at=before
        )
        is False
    )
    # The password moved.
    assert (
        credential_change_invalidates(
            issued, password_changed_at=after, mfa_changed_at=before
        )
        is True
    )
    # The second factor moved, and nothing else did. This is the case a
    # password-only check answers wrongly.
    assert (
        credential_change_invalidates(
            issued, password_changed_at=before, mfa_changed_at=after
        )
        is True
    )
    # Neither is set, which is every user before they change either.
    assert (
        credential_change_invalidates(
            issued, password_changed_at=None, mfa_changed_at=None
        )
        is False
    )
