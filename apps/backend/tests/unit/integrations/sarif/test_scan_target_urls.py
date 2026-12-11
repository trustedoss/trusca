# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""``scan_target`` refuses credentials and drops URL query values."""

from __future__ import annotations

import random
import re
import time

import pytest

from integrations.sarif import SarifError, bound_scan_target_raw, normalize_scan_target

_GATES = ("sca", "container", "dast")
_PASSWORD = "hunter2"

_WITH_USERINFO = [
    f"https://u:{_PASSWORD}@host/app",
    f"https://{_PASSWORD}@host/app",
    f"HTTPS://u:{_PASSWORD}@host",
    f"https:/u:{_PASSWORD}@host/app",
    f"https:///u:{_PASSWORD}@host/app",
    f"https:\\\\u:{_PASSWORD}@host\\app",
    f"https:u:{_PASSWORD}@host",
    f"git+ssh://u:{_PASSWORD}@host/repo",
    f"oci://u:{_PASSWORD}@registry/img:1",
    f"file://u:{_PASSWORD}@host/a",
    f"//u:{_PASSWORD}@host/app",
    f"//{_PASSWORD}@host/app",
    f"u:{_PASSWORD}@host/app",
    f"user:{_PASSWORD}@host",
    f"/u:{_PASSWORD}@host/app",
    # Hidden behind what normalization removes.
    f"  https://u:{_PASSWORD}@host",
    f"./https://u:{_PASSWORD}@host",
    f"././ ./u:{_PASSWORD}@host",
    f"./ //u:{_PASSWORD}@host",
    f".\\https://u:{_PASSWORD}@host",
    f"/ https://u:{_PASSWORD}@host",
    f"https://u:{_PASSWORD}@host/ /",
    f"ht\x00tps://u:{_PASSWORD}@host",
    f"https://u:{_PASSWORD}\u202e@host",
    # Further inside the value.
    f"mirror/https://u:{_PASSWORD}@host/img",
    f"mirror/file:/u:{_PASSWORD}@host",
    f"?#./file:/u:{_PASSWORD}@",
    f"https://host/p?u=https://u:{_PASSWORD}@evil",
    # A password holding a character that ends the authority early.
    f"https://u:{_PASSWORD}?x@host/app",
    f"https://u:{_PASSWORD}#x@host/app",
    f"https://u:{_PASSWORD}/x@host/app",
    # With a digest after the host.
    f"u:{_PASSWORD}@registry/img@sha256:" + "a" * 64,
]


@pytest.mark.parametrize("gate", _GATES)
@pytest.mark.parametrize("raw", _WITH_USERINFO)
def test_userinfo_is_refused_in_every_gate(raw: str, gate: str) -> None:
    with pytest.raises(SarifError) as caught:
        normalize_scan_target(raw, check_type=gate)
    assert caught.value.code == "scan_target_userinfo"
    assert _PASSWORD not in caught.value.message
    assert _PASSWORD not in str(caught.value)


_DIGEST = "@sha256:" + "0123456789abcdef" * 4


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("nginx" + _DIGEST, "docker.io/library/nginx"),
        ("nginx:1.2" + _DIGEST, "docker.io/library/nginx"),
        ("ghcr.io/org/app:1" + _DIGEST, "ghcr.io/org/app"),
        ("localhost:5000/app" + _DIGEST, "localhost:5000/app"),
        ("localhost:5000/app:2", "localhost:5000/app"),
        ("org/app@SHA256:" + "A" * 64, "docker.io/org/app"),
        ("org/app@sha512:" + "a" * 128, "docker.io/org/app"),
    ],
)
def test_image_references_are_not_userinfo(raw: str, expected: str) -> None:
    assert normalize_scan_target(raw, check_type="container") == expected


def test_a_digest_is_not_userinfo_outside_containers_or_in_a_url() -> None:
    for raw in ("nginx:1.2" + _DIGEST, "docker://nginx:1.2" + _DIGEST):
        for gate in _GATES:
            normalize_scan_target(raw, check_type=gate)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("services/api", "services/api"),
        ("@scope/package", "@scope/package"),
        ("packages/@scope/pkg", "packages/@scope/pkg"),
        ("/opt/@scope", "/opt/@scope"),
        # Repeated slashes collapse (spec 6.3).
        ("file:///work/@scope/pkg", "file:/work/@scope/pkg"),
        ("C:/work/@scope", "C:/work/@scope"),
        # Plain paths keep what would be a query or fragment in a URL.
        ("matrix/py3.12 #2", "matrix/py3.12 #2"),
        ("why?/dir", "why?/dir"),
        ("a:b?c#d", "a:b?c#d"),
    ],
)
def test_plain_values_are_accepted_unaffected(raw: str, expected: str) -> None:
    assert normalize_scan_target(raw, check_type="sca") == expected


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("https://host/app?token=VALUE#frag", "https:/host/app"),
        ("https://host/app/?token=VALUE", "https:/host/app"),
        ("https://host:8443/a#VALUE", "https:/host:8443/a"),
        ("https://host?email=a@VALUE", "https:/host"),
        ("https://host/@scope?x=VALUE", "https:/host/@scope"),
        ("./https://host/a?VALUE", "https:/host/a"),
        ("  //host/a?token=VALUE", "/host/a"),
        ("https:/host/a?VALUE", "https:/host/a"),
        ("https://host/a /?VALUE", "https:/host/a"),
        ("http://[::1]:80/a?VALUE", "http:/[::1]:80/a"),
    ],
)
def test_url_shaped_values_lose_query_and_fragment(raw: str, expected: str) -> None:
    value = normalize_scan_target(raw, check_type="sca")
    assert value == expected
    assert "VALUE" not in value
    assert normalize_scan_target(value, check_type="sca") == value


@pytest.mark.parametrize("gate", _GATES)
def test_idempotent_and_closed_over_random_input(gate: str) -> None:
    """Whatever comes out is accepted again unchanged, and holds no password."""
    tokens = [
        "https:",
        "file:",
        "oci:",
        "/",
        "/",
        "/",
        "//",
        "u:",
        _PASSWORD,
        "@",
        "host",
        ":",
        "443",
        "?",
        "#",
        "./",
        " ",
        "\\",
        "app",
        "docker.io",
        _DIGEST,
        "@sha256:",
        "\x01",
        ".",
    ]
    chooser = random.Random(5)  # noqa: S311 - deterministic test data
    outcomes = {"ok": 0, "refused": 0}
    for _ in range(40_000):
        raw = "".join(chooser.choice(tokens) for _ in range(chooser.randint(1, 10)))
        try:
            once = normalize_scan_target(raw, check_type=gate)
        except SarifError as exc:
            assert exc.code in ("scan_target_userinfo", "scan_target_too_long"), (raw, exc.code)
            outcomes["refused"] += 1
            continue
        outcomes["ok"] += 1
        assert normalize_scan_target(once, check_type=gate) == once, raw
        # No password in a userinfo position: at the start or after ``scheme:/``.
        # ``name:tag@sha256:<digest>`` is an image reference and cannot be told
        # apart from a user and password in front of a host called ``sha256``.
        position = r"(?:\A/*|(?<![a-z])(?:https|oci):/+)"
        leaked = re.search(rf"{position}u:{_PASSWORD}@(?!sha256:[0-9a-f]{{32}})", once)
        assert not leaked, (raw, once)
    assert min(outcomes.values()) > 1000, outcomes


@pytest.mark.parametrize(
    "raw",
    [
        "a:/" * 1365,
        "ab://" * 800 + "@",
        "https://" + "a" * 4000 + "@",
        "https:" + "/" * 4080,
        "@" * 4096,
        "./ " * 1365 + "x",
        "@sha256:" * 500,
    ],
)
@pytest.mark.parametrize("gate", _GATES)
def test_adversarial_values_are_quick(raw: str, gate: str) -> None:
    started = time.perf_counter()
    try:
        normalize_scan_target(raw, check_type=gate)
    except SarifError as exc:
        assert exc.code != "internal_error"
    assert time.perf_counter() - started < 1.0


@pytest.mark.parametrize("raw", _WITH_USERINFO)
def test_raw_value_never_returns_userinfo(raw: str) -> None:
    for gate in _GATES:
        assert bound_scan_target_raw(raw, check_type=gate) == ""


@pytest.mark.parametrize(
    "raw",
    [
        # The ``@`` lies beyond the column length and beyond the identity cap.
        f"https://u:{_PASSWORD}" + "x" * 5000 + "@host",
        f"https://u:{_PASSWORD}" + "x" * 9000 + "@host",
        f"u:{_PASSWORD}" + "x" * 5000 + "@host",
    ],
)
def test_raw_value_is_inspected_before_it_is_cut(raw: str) -> None:
    for gate in _GATES:
        assert bound_scan_target_raw(raw, check_type=gate) == ""


@pytest.mark.parametrize(
    ("raw", "stored"),
    [
        # URL-shaped: query and fragment go, everything else stays as received.
        ("https://Host//app/?token=VALUE#frag", "https://Host//app/"),
        ("https://host/app#VALUE", "https://host/app"),
        ("  ./https://host/a?VALUE", "  ./https://host/a"),
        ("//host/a?token=VALUE", "//host/a"),
        ("./ //host/a#VALUE", "./ //host/a"),
        ("https:\\\\host\\a?VALUE", "https:\\\\host\\a"),
        ("https:/host/a?VALUE", "https:/host/a"),
        ("ht\x00tps://host/a?VALUE", "https://host/a"),
        ("https://host/" + "a" * 5000 + "?VALUE", "https://host/" + "a" * 4083),
        # Not URL-shaped: raw.
        ("  ./Services//API/ ", "  ./Services//API/ "),
        ("matrix/py3.12 #2", "matrix/py3.12 #2"),
        ("why?/dir", "why?/dir"),
        ("C:/dir/#1", "C:/dir/#1"),
        ("nginx:1.2" + _DIGEST, "nginx:1.2" + _DIGEST),
        ("packages/@scope/pkg", "packages/@scope/pkg"),
        ("a\x00b\u202e", "ab"),
        ("a" * 5000, "a" * 4096),
    ],
)
def test_raw_value_loses_only_a_url_query_and_fragment(raw: str, stored: str) -> None:
    assert bound_scan_target_raw(raw, check_type="sca") == stored
    assert bound_scan_target_raw(stored, check_type="sca") == stored


@pytest.mark.parametrize("gate", _GATES)
def test_raw_and_normalized_values_agree(gate: str) -> None:
    """Re-applying the rules to the stored raw value gives the same target, and
    the raw value is empty exactly when normalization refuses for userinfo."""
    tokens = [
        "https:",
        "file:",
        "/",
        "/",
        "//",
        "u:",
        _PASSWORD,
        "@",
        "host",
        ":",
        "443",
        "?",
        "#",
        "./",
        " ",
        "\\",
        "app",
        "docker.io",
        _DIGEST,
        "\x01",
    ]
    chooser = random.Random(11)  # noqa: S311 - deterministic test data
    compared = refused = 0
    for _ in range(40_000):
        raw = "".join(chooser.choice(tokens) for _ in range(chooser.randint(1, 10)))
        stored = bound_scan_target_raw(raw, check_type=gate)
        try:
            target = normalize_scan_target(raw, check_type=gate)
        except SarifError as exc:
            if exc.code == "scan_target_userinfo":
                # A later round can find it where the first look did not.
                refused += 1
            continue
        assert normalize_scan_target(stored, check_type=gate) == target, (raw, stored)
        compared += 1
    assert compared > 1000 and refused > 1000


# ---------------------------------------------------------------------------
# ``x@host`` is userinfo, with or without a scheme or a password
# ---------------------------------------------------------------------------

_S = "S3cr3tT0ken"
_HEX = "0123456789abcdef" * 4

_USER_AT_HOST = [
    "git@github.com:org/repo",
    "git@github.com/org/repo",
    f"{_S}@github.com/org/repo",
    f"{_S}@github.com:org/repo",
    f"{_S}@registry.example.com/app:1",
    f"{_S}@registry.example.com",
    f"{_S}@10.0.0.1:/srv/repo",
    f"{_S}@10.0.0.1",
    f"{_S}@localhost/repo",
    f"{_S}@LocalHost",
    f"{_S}@[::1]/repo",
    f"{_S}@[2001:db8::1]:/srv",
    # The scp form: a host without a dot, then ``:path``.
    f"{_S}@buildserver:org/repo",
    f"{_S}@registry:5000/app",
    # Domains that begin with digits are not versions.
    f"{_S}@163.com/a",
    f"{_S}@1password.com",
    f"{_S}@10.0.0.1.nip.io/a",
    f"{_S}@host.example.com.",
    f"{_S}@xn--80ak6aa92e.xn--p1ai/a",
    f"{_S}@host.example.com?x=1",
    f"{_S}@host.example.com#f",
    # Not only at the start of the value.
    f"mirror/{_S}@host.example.com/app",
    f"file:///{_S}@host.example.com/app",
    f"user:pa#{_S}@host.example.com/app",
    f"user:pa/{_S}@host.example.com/app",
    f"user:pa?{_S}@host.example.com/app",
    "john@example.com",
    f"a@@host.example.com{_S}.com",
    # A digest only counts at the end, and only with 32 hex digits or more.
    f"{_S}@sha256:{_HEX[:31]}",
    f"{_S}@sha256:{_HEX}/more",
    f"{_S}@sha1:{_HEX}",
]


@pytest.mark.parametrize("gate", _GATES)
@pytest.mark.parametrize("raw", _USER_AT_HOST)
def test_user_at_host_is_refused(raw: str, gate: str) -> None:
    with pytest.raises(SarifError) as caught:
        normalize_scan_target(raw, check_type=gate)
    assert caught.value.code == "scan_target_userinfo"
    assert _S not in str(caught.value)
    assert bound_scan_target_raw(raw, check_type=gate) == ""


@pytest.mark.parametrize(
    "raw",
    [
        # ``name:password@`` stays refused even when what follows is no host.
        f"user:{_S}@registry",
        f"user:{_S}@registry/app",
    ],
)
def test_a_name_and_password_before_a_bare_word_stays_refused(raw: str) -> None:
    with pytest.raises(SarifError):
        normalize_scan_target(raw, check_type="sca")


@pytest.mark.parametrize(
    "raw",
    [
        # npm scopes: ``@`` starts a path segment.
        "@scope/pkg",
        "apps/@scope/pkg",
        "apps/@my.org.dev/pkg",
        "/opt/@scope",
        # A version, not a host.
        "pkg@1.2.3",
        "name@1.0",
        "name@v2.1.0",
        "name@1",
        "pkg@1.0-SNAPSHOT",
        "pkg@2.0.0-rc.1+build",
        "maven:org.x:lib@1.0",
        "maven:org.x:lib@5.3.1.RELEASE",
        "org.apache:log4j@2.17.1.Final",
        "apps/api/pkg@1.2.3/sub",
        "services/api@v2",
        # A bare word is no host.
        "foo@bar",
        "pkg@latest",
        "a@b_c",
    ],
)
def test_scopes_and_versions_are_not_userinfo(raw: str) -> None:
    assert normalize_scan_target(raw, check_type="sca") == raw
    assert bound_scan_target_raw(raw, check_type="sca") == raw


@pytest.mark.parametrize("algorithm", ["sha256", "sha384", "sha512", "SHA256"])
def test_a_trailing_digest_is_allowed_in_every_gate(algorithm: str) -> None:
    for gate in _GATES:
        for raw in (
            f"nginx@{algorithm}:{_HEX}",
            f"ghcr.io/org/app:1@{algorithm}:{_HEX}",
            f"registry.example.com:5000/app@{algorithm}:{_HEX[:32]}",
        ):
            normalize_scan_target(raw, check_type=gate)


# ---------------------------------------------------------------------------
# A host as the first segment makes a value URL-shaped
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "kept"),
    [
        (f"host.example.com?token={_S}", "host.example.com"),
        (f"host.example.com:8443?token={_S}", "host.example.com:8443"),
        (f"host.example.com/app?token={_S}", "host.example.com/app"),
        (f"host.example.com#{_S}", "host.example.com"),
        (f"localhost:3000/x#{_S}", "localhost:3000/x"),
        (f"localhost?t={_S}", "localhost"),
        (f"10.0.0.1/app?t={_S}", "10.0.0.1/app"),
        (f"[::1]:8080/app?t={_S}", "[::1]:8080/app"),
        (f"ghcr.io/org/app:1?x={_S}", "ghcr.io/org/app:1"),
        (f"HOST.EXAMPLE.COM?t={_S}", "HOST.EXAMPLE.COM"),
        # A port settles it, whatever the last label is.
        (f"build.sh:8080?t={_S}", "build.sh:8080"),
        # A name that is not a file suffix is a host.
        (f"my.app?t={_S}", "my.app"),
    ],
)
def test_a_host_first_value_loses_query_and_fragment(raw: str, kept: str) -> None:
    assert normalize_scan_target(raw, check_type="dast") == kept
    assert bound_scan_target_raw(raw, check_type="dast") == kept


@pytest.mark.parametrize(
    "raw",
    [
        "what?.txt",
        "src/a#b",
        "package.json",
        "package.json#dependencies",
        "app.war?x",
        "app.war/WEB-INF#lib",
        "requirements.txt#py312",
        "Directory.Build.props#net8",
        "pom.xml?profile=ci",
        "deploy.sh#prod",
        "README.MD#a",
        "my.service.yaml#a",
        # No dot-host first segment.
        "matrix/py3.12 #2",
        ".github/workflows#ci",
        "v1.2/notes#a",
        "a:b?c#d",
        "C#/project",
        "/opt/host.example.com/a#b",
        "apps/host.example.com?x",
    ],
)
def test_file_like_and_plain_paths_keep_their_characters(raw: str) -> None:
    """Their verdict units must not move."""
    assert normalize_scan_target(raw, check_type="sast") == raw
    assert bound_scan_target_raw(raw, check_type="sast") == raw


def test_the_file_suffixes_hold_no_common_top_level_domain() -> None:
    from integrations.sarif.targets import FILE_NAME_SUFFIXES

    assert not FILE_NAME_SUFFIXES & {"com", "net", "org", "io", "dev", "app", "kr", "local"}
    assert all(suffix == suffix.lower() for suffix in FILE_NAME_SUFFIXES)


def test_a_container_key_is_host_first_and_keeps_no_query() -> None:
    assert normalize_scan_target("app.war?x", check_type="container") == (
        "docker.io/library/app.war"
    )
    assert bound_scan_target_raw("app.war?x", check_type="container") == "app.war"
    assert normalize_scan_target("nginx", check_type="container") == "docker.io/library/nginx"


@pytest.mark.parametrize(
    "raw",
    [
        "a." * 2047 + "1",
        "x@" + "a." * 2046 + "1",
        "x@a." * 1024,
        "x@" + "1." * 2047,
        "x@1" * 1365,
        "@a" * 2048,
        "x@" + "a" * 4090,
        "x@[" + ":" * 4090,
        "a:" * 2048,
        "a.com" * 819,
        "host.com" + " " * 4080 + "?",
        "sha256:" * 500 + "@sha256:" + "a" * 400,
        ("@sha256:" + "a" * 32 + " /") * 90,
    ],
)
@pytest.mark.parametrize("gate", _GATES)
def test_host_detection_is_quick_on_adversarial_values(raw: str, gate: str) -> None:
    started = time.perf_counter()
    try:
        once = normalize_scan_target(raw, check_type=gate)
    except SarifError as exc:
        assert exc.code in ("scan_target_userinfo", "scan_target_too_long")
    else:
        assert normalize_scan_target(once, check_type=gate) == once
    bound_scan_target_raw(raw, check_type=gate)
    assert time.perf_counter() - started < 1.0


def _assert_raw_keeps_no_dropped_query(key: str, stored: str, raw: str) -> None:
    if "?" in stored or "#" in stored:
        assert "?" in key or "#" in key, (raw, key, stored)


@pytest.mark.parametrize("gate", _GATES)
def test_idempotent_over_random_hosts_versions_and_queries(gate: str) -> None:
    tokens = [
        "host",
        ".com",
        ".json",
        "localhost",
        "10.0.0.1",
        "1.0",
        "v2",
        "@",
        "@scope",
        ":",
        "8443",
        "/",
        "/",
        "//",
        "./",
        " ",
        "?",
        "#",
        "S",
        "nginx",
        "docker.io",
        _DIGEST,
        ".",
        "\\",
    ]
    chooser = random.Random(23)  # noqa: S311 - deterministic test data
    outcomes = {"ok": 0, "refused": 0}
    for _ in range(60_000):
        raw = "".join(chooser.choice(tokens) for _ in range(chooser.randint(1, 9)))
        try:
            once = normalize_scan_target(raw, check_type=gate)
        except SarifError as exc:
            assert exc.code == "scan_target_userinfo", (raw, exc.code)
            outcomes["refused"] += 1
            continue
        outcomes["ok"] += 1
        assert normalize_scan_target(once, check_type=gate) == once, raw
        stored = bound_scan_target_raw(raw, check_type=gate)
        assert bound_scan_target_raw(stored, check_type=gate) == stored, (raw, stored)
        # The column never holds a query or fragment that the key dropped.
        _assert_raw_keeps_no_dropped_query(once, stored, raw)
        assert normalize_scan_target(stored, check_type=gate) == once, (raw, stored)
    assert min(outcomes.values()) > 1000, outcomes


# ---------------------------------------------------------------------------
# A version is the whole token, not a prefix of a domain
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("gate", _GATES)
@pytest.mark.parametrize(
    "raw",
    [
        f"oauth2:{_S}@1.0.example.com",
        f"oauth2:{_S}@v2.0.corp.example.com/r",
        f"{_S}@1.2.3.nip.io",
        f"{_S}@10.0.example.com",
        # The same through suffixes, qualifiers and the other terminators.
        f"{_S}@1.0-a.example.com",
        # ``+`` cannot be in a host name, so only the password form says anything.
        f"oauth2:{_S}@1.0+build.example.com",
        f"{_S}@1.0.Final.example.com",
        f"{_S}@1.x.example.com",
        f"{_S}@1.0.rc1.example.com:8080",
        f"oauth2:{_S}@1.0.example.com?x",
        f"mirror/{_S}@2.5.registry.internal/app",
        f"oauth2:{_S}@1.0.tgz",
        # ``.ga`` is a country domain, so it is not taken as a qualifier.
        f"{_S}@10.0.ga",
        "u:pw@10.0.0.1",
        # Four numbers read as an IPv4 address (known limitation).
        "pkg@1.0.0.0",
    ],
)
def test_a_domain_that_starts_like_a_version_is_userinfo(raw: str, gate: str) -> None:
    with pytest.raises(SarifError) as caught:
        normalize_scan_target(raw, check_type=gate)
    assert caught.value.code == "scan_target_userinfo"
    assert bound_scan_target_raw(raw, check_type=gate) == ""


@pytest.mark.parametrize(
    "version",
    [
        "1",
        "1.0",
        "1.2.3",
        "v2.1.0",
        "V3",
        "20260101",
        "1.x",
        "2.x.x",
        "1.0-SNAPSHOT",
        "1.0.0-rc.1+build.5",
        "5.3.1.RELEASE",
        "2.17.1.Final",
        "4.1.0.Beta1",
        "3.0.0.M2",
        "9.4.1.jre11",
        "1.0.post1",
        "31.1-jre",
        "1.2.3+sha-abc123",
    ],
)
def test_whole_versions_stay_allowed_with_or_without_a_coordinate(version: str) -> None:
    for raw in (
        f"pkg@{version}",
        f"maven:org.x:lib@{version}",
        f"apps/pkg@{version}/sub",
        f"pkg@{version}:variant",
    ):
        assert normalize_scan_target(raw, check_type="sca") == raw


def test_no_version_qualifier_is_a_common_top_level_domain() -> None:
    for label in ("com", "net", "org", "io", "dev", "app", "ga", "kr", "local", "post", "rc"):
        with pytest.raises(SarifError):
            normalize_scan_target(f"{_S}@10.0.{label}", check_type="sca")


@pytest.mark.parametrize("gate", _GATES)
def test_version_parsing_is_quick_on_adversarial_values(gate: str) -> None:
    for raw in (
        "x@1" + ".1" * 2040 + ".z",
        "x@1" + "-a" * 2040 + "!",
        "x@1" + "+1.x" * 1000 + "!",
        "a@1" * 1365,
        "x@1" + " " * 4080 + "!",
        "x@" + "1" * 4090,
    ):
        started = time.perf_counter()
        try:
            normalize_scan_target(raw, check_type=gate)
        except SarifError as exc:
            assert exc.code in ("scan_target_userinfo", "scan_target_too_long")
        assert time.perf_counter() - started < 1.0, raw[:20]


# ---------------------------------------------------------------------------
# A container value keeps no query or fragment, in either column
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "key", "stored"),
    [
        (f"app?token={_S}", "docker.io/library/app", "app"),
        (f"team/app:1.2?token={_S}", "docker.io/team/app", "team/app:1.2"),
        (f"/ghcr.io/org/app?sig={_S}", "ghcr.io/org/app", "/ghcr.io/org/app"),
        (f"app#{_S}", "docker.io/library/app", "app"),
        (f"app:1?x=1#{_S}", "docker.io/library/app", "app:1"),
        (f"src/#{_S}", "docker.io/library/src", "src/"),
        (f".\\app?t={_S}", "docker.io/library/app", ".\\app"),
        # Only a query or fragment: there is no image, so nothing at all.
        (f"?{_S}", "", ""),
        (f"#{_S}", "", ""),
        (f" ./?{_S}", "", " ./"),
        (f"/?{_S}", "", "/"),
    ],
)
def test_a_container_value_loses_its_query_in_both_columns(raw, key, stored) -> None:
    assert normalize_scan_target(raw, check_type="container") == key
    assert normalize_scan_target(key, check_type="container") == key
    assert bound_scan_target_raw(raw, check_type="container") == stored
    assert normalize_scan_target(stored, check_type="container") == key


@pytest.mark.parametrize("gate", _GATES)
def test_the_raw_column_never_keeps_a_query_the_key_dropped(gate: str) -> None:
    """Fuzz: a marker placed after ``?`` or ``#`` that the key no longer holds
    is not in the raw column either."""
    marker = "ZZMARK"
    heads = [
        "app",
        "team/app:1.2",
        "/ghcr.io/org/app",
        "ghcr.io/x",
        "host.example.com",
        "package.json",
        "what",
        "src/",
        "./",
        " ",
        "/",
        "//",
        "https://h/",
        "localhost:1",
        "C#",
        "a.b/c",
        "\\",
        ":",
        "@scope/p",
        "pkg@1.0",
        "docker.io",
    ]
    joints = ["?", "#", "/?", "/ #", "? ./", "#/", " ?", "?x#", ""]
    tails = ["", "/", " ", "/ ", "./", "?y", "#z", ":1", "/more"]
    chooser = random.Random(41)  # noqa: S311 - deterministic test data
    dropped = kept = 0
    for _ in range(30_000):
        raw = "".join(chooser.choice(heads) for _ in range(chooser.randint(0, 3)))
        raw += chooser.choice(joints) + marker + chooser.choice(tails)
        try:
            key = normalize_scan_target(raw, check_type=gate)
        except SarifError:
            continue
        stored = bound_scan_target_raw(raw, check_type=gate)
        _assert_raw_keeps_no_dropped_query(key, stored, raw)
        had_query = any(c in raw.split(marker)[0] for c in "?#")
        if had_query and marker not in key:
            assert marker not in stored, (raw, key, stored)
            dropped += 1
        elif had_query:
            kept += 1
        if gate == "container":
            assert not set("?#") & set(key + stored), (raw, key, stored)
    assert dropped > 500, (dropped, kept)
