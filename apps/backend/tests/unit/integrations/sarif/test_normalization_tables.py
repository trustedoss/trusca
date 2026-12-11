# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Spec 6.3, 6.4, 6.6 and 6.7 tables, plus ``location_uri``."""

from __future__ import annotations

import hashlib
from typing import Any

import pytest

from integrations.sarif import (
    SarifError,
    bound_scan_target_raw,
    normalize_dast_url,
    normalize_scan_target,
    normalize_tool_family,
)
from integrations.sarif.fingerprint import (
    MAX_SNIPPET_CHARS,
    checkov_block_header,
    grype_vulnerability_id,
    normalize_purl,
    snippet_sha256,
    trivy_package_ref,
)
from integrations.sarif.text import bound_identity
from integrations.sarif.uris import UriResolver

from . import _fixtures as fx


@pytest.mark.parametrize(
    ("name", "family"),
    [
        ("gitleaks", "gitleaks"),
        ("Semgrep OSS", "semgrep"),
        ("  Checkov  ", "checkov"),
        ("Trivy", "trivy"),
        ("grype", "grype"),
        ("ZAP", "zap"),
        ("OWASP ZAP", "zap"),
        ("CodeQL", "codeql"),
        ("My Tool 1.2.3", "my tool"),
        ("Trivy 0.76.1", "trivy"),
        # The alias table is consulted again once the version tail is gone.
        ("Semgrep OSS 1.0", "semgrep"),
        ("OWASP ZAP 2.17.0", "zap"),
        ("semgrep pro 1.0", "semgrep pro"),
        ("tool2", "tool2"),
        ("tool v2", "tool v2"),
        ("a\x00b‮", "ab"),
        ("   ", ""),
        (None, ""),
        (5, ""),
        ("x" * 500, "x" * 128),
    ],
)
def test_tool_family(name: object, family: str) -> None:
    assert normalize_tool_family(name) == family


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("", ""),
        ("  services/api  ", "services/api"),
        ("services\\api", "services/api"),
        ("services//api///", "services/api"),
        ("./services/api/", "services/api"),
        ("././x", "x"),
        ("./ x /", "x"),
        ("Services/API", "Services/API"),
        ("app\x00\n‮", "app"),
        ("org/app:1.2", "org/app:1.2"),
    ],
)
def test_scan_target_outside_containers(raw: str, expected: str) -> None:
    assert normalize_scan_target(raw, check_type="sca") == expected


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("org/app:1.2", "docker.io/org/app"),
        ("docker.io/org/app", "docker.io/org/app"),
        ("Docker.IO/org/app@sha256:" + "a" * 64, "docker.io/org/app"),
        ("nginx", "docker.io/library/nginx"),
        ("docker.io/nginx:latest", "docker.io/library/nginx"),
        ("ghcr.io/org/app:v1", "ghcr.io/org/app"),
        ("GHCR.io/Org/App", "ghcr.io/Org/App"),
        ("ghcr.io/app", "ghcr.io/app"),
        ("localhost:5000/app:2", "localhost:5000/app"),
        ("localhost/app", "localhost/app"),
        ("registry.local:5000/a/b/c:tag@sha256:" + "0" * 32, "registry.local:5000/a/b/c"),
        ("", ""),
        (":tag", ""),
    ],
)
def test_scan_target_for_containers(raw: str, expected: str) -> None:
    value = normalize_scan_target(raw, check_type="container")
    assert value == expected
    assert normalize_scan_target(value, check_type="container") == value


def test_registries_stay_apart() -> None:
    assert normalize_scan_target("ghcr.io/org/app", check_type="container") != (
        normalize_scan_target("org/app", check_type="container")
    )


@pytest.mark.parametrize("raw", ["a" * 256, "a" * 5000])
def test_scan_target_too_long(raw: str) -> None:
    with pytest.raises(SarifError) as caught:
        normalize_scan_target(raw, check_type="sca")
    assert caught.value.code == "scan_target_too_long"


def test_scan_target_limit_applies_after_normalization() -> None:
    assert normalize_scan_target("./" + "a" * 255 + "/", check_type="sca") == "a" * 255


def test_scan_target_raw_is_bounded_and_clean() -> None:
    assert bound_scan_target_raw("a\x00" + "b" * 5000, check_type="sca") == "a" + "b" * 4095


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("HTTP://Example.COM:80/Path/?id=1#frag", "http://example.com/Path/?id"),
        ("https://example.com:443/a", "https://example.com/a"),
        ("https://example.com:80/a", "https://example.com:80/a"),
        ("http://example.com:8080/a?z=1&a=2&m", "http://example.com:8080/a?a&m&z"),
        ("http://example.com/item.html?id=1", "http://example.com/item.html?id"),
        ("http://user:pw@example.com/x", "http://example.com/x"),
        ("http://example.com/x?", "http://example.com/x"),
        ("http://[::1]:80/x", "http://[::1]/x"),
        ("item.html?id=1", "item.html?id"),
        ("http://[bad/x?token=abc", "http://[bad/x?token"),
        ("http://user:pw@[bad/x", "http://[bad/x"),
    ],
)
def test_dast_url(raw: str, expected: str) -> None:
    assert normalize_dast_url(raw) == expected
    assert normalize_dast_url(expected) == expected


def test_snippet_hash_normalizes_whitespace() -> None:
    expected = hashlib.sha256(b"a = 1\nb").hexdigest()
    assert snippet_sha256("   a   =\t1  \r\n\n\n  b \n") == expected
    assert snippet_sha256("a = 1\nc") != expected
    assert snippet_sha256("  \n\t ") is None
    assert snippet_sha256(None) is None
    # A lone surrogate must hash, not raise.
    assert snippet_sha256("\ud800") is not None
    # Hashing a prefix could merge two findings, so a huge snippet has none.
    assert snippet_sha256("a" * (MAX_SNIPPET_CHARS + 1)) is None


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        ('resource "aws_s3_bucket" "logs" {', "aws_s3_bucket.logs"),
        ('  resource  "t"  "n"{  ', "t.n"),
        ('data "aws_iam_policy" "p" {', "data.aws_iam_policy.p"),
        ('module "vpc" {', "module.vpc"),
        ('module "vpc"', "module.vpc"),
        ('provider "aws" {', None),
        ('resource "only-type" {', None),
        ('resource "t" "n" {}', None),
        ("FROM debian:12", None),
        ("apiVersion: v1", None),
        ("", None),
    ],
)
def test_checkov_block_header(line: str, expected: str | None) -> None:
    assert checkov_block_header(line) == expected


@pytest.mark.parametrize(
    ("purl", "canonical"),
    [
        (
            "pkg:deb/debian/libstdc%2B%2B6@12.2.0-14?arch=arm64&distro=debian-12.0",
            "pkg:deb/debian/libstdc++6@12.2.0-14",
        ),
        (
            "pkg:DEB/debian/zlib1g@1%3A1.2.13.dfsg-1#sub/path",
            "pkg:deb/debian/zlib1g@1:1.2.13.dfsg-1",
        ),
        ("pkg:npm/%40angular/core@17.0.0", "pkg:npm/@angular/core@17.0.0"),
        ("pkg:npm/@angular/core", "pkg:npm/@angular/core"),
        ("pkg:npm/@scope@1", "pkg:npm/@scope@1"),
        ("pkg:golang/github.com/a/b@v1.0.0", "pkg:golang/github.com/a/b@v1.0.0"),
        ("pkg:npm", None),
        ("npm/a@1", None),
        ("", None),
    ],
)
def test_purl_normalization(purl: str, canonical: str | None) -> None:
    parsed = normalize_purl(purl)
    assert (parsed[0] if parsed else None) == canonical
    if canonical:
        again = normalize_purl(canonical)
        assert again is not None and again[0] == canonical


@pytest.mark.parametrize(
    ("rule_id", "namespace", "name", "expected"),
    [
        ("CVE-2021-44228-log4j-core", "org.apache.logging.log4j", "log4j-core", "CVE-2021-44228"),
        ("GHSA-aaaa-bbbb-cccc-@babel/core", "@babel", "core", "GHSA-aaaa-bbbb-cccc"),
        ("CVE-1-github.com/a/b", "github.com/a", "b", "CVE-1"),
        ("CVE-1-PyYAML", "", "pyyaml", "CVE-1"),
        ("CVE-1-other", "", "pkg", "CVE-1-other"),
        ("-pkg", "", "pkg", "-pkg"),
        ("CVE-1", "", "", "CVE-1"),
    ],
)
def test_grype_vulnerability_id(rule_id: str, namespace: str, name: str, expected: str) -> None:
    assert grype_vulnerability_id(rule_id, namespace, name) == expected


@pytest.mark.parametrize(
    ("message", "expected"),
    [
        ("java/pom.xml: org.a:b@2.14.1", "org.a:b@2.14.1"),
        ("library/img: apt@2.6.1", "apt@2.6.1"),
        ("package-lock.json: @babel/core@7.0.0", "@babel/core@7.0.0"),
        ("/opt/app/app.env", None),
        ("file: @scope", None),
        ("", None),
    ],
)
def test_trivy_package_ref(message: str, expected: str | None) -> None:
    assert trivy_package_ref(message) == expected


@pytest.mark.parametrize(
    ("location", "expected"),
    [
        ({"uri": "./src/a.py"}, "src/a.py"),
        ({"uri": ".//./src/a.py"}, "src/a.py"),
        ({"uri": "/opt/app/app.env"}, "opt/app/app.env"),
        ({"uri": "src\\a.py"}, "src/a.py"),
        ({"uri": "file:///work/repo/a.py"}, "work/repo/a.py"),
        ({"uri": "file:a.py"}, "a.py"),
        ({"uri": "https://token@example.com/a"}, "https://example.com/a"),
        ({"uri": "a.py", "uriBaseId": "%SRCROOT%"}, "a.py"),
        # A relative base is part of the repository path.
        ({"uri": "a.py", "uriBaseId": "SUB"}, "services/api/a.py"),
        # An absolute base is the runner's checkout: never part of the path.
        ({"uri": "a.py", "uriBaseId": "ROOT"}, "a.py"),
        ({"uri": "file:///home/runner/work/a.py", "uriBaseId": "ROOT"}, "a.py"),
        ({"uri": "a.py", "uriBaseId": "LOOP"}, "x/y/a.py"),
        ({"index": 0}, "from/artifacts.py"),
        ({"index": 0, "uri": "own.py"}, "own.py"),
        ({"index": 9}, ""),
        ({"index": -1}, ""),
        ({"index": True}, ""),
        ({}, ""),
        ("nope", ""),
    ],
)
def test_location_uri(location: object, expected: str) -> None:
    bases = {
        "ROOT": {"uri": "file:///home/runner/work/"},
        "SUB": {"uri": "api/", "uriBaseId": "SERVICES"},
        "SERVICES": {"uri": "services", "uriBaseId": "ROOT"},
        "LOOP": {"uri": "y/", "uriBaseId": "LOOP2"},
        "LOOP2": {"uri": "x/", "uriBaseId": "LOOP"},
    }
    artifacts = [{"location": {"uri": "./from/artifacts.py"}}]
    resolver = UriResolver(bases, artifacts, dast=False)
    assert resolver.resolve(location) == expected
    assert resolver.resolve(location) == expected


def test_checkout_root_does_not_change_the_fingerprint() -> None:
    def with_root(root: str) -> Any:
        def change(document: dict[str, Any]) -> None:
            run = document["runs"][0]
            run["originalUriBaseIds"] = {"%SRCROOT%": {"uri": root}}
            for result in run["results"]:
                location = result["locations"][0]["physicalLocation"]["artifactLocation"]
                location["uri"] = root + location["uri"]

        return change

    base = fx.fingerprints(fx.normalize(fx.SEMGREP))
    for root in ("file:///home/runner/a/", "file:///builds/group/b/"):
        assert fx.fingerprints(fx.normalize(fx.SEMGREP, change=with_root(root))) == base


def test_long_identity_values_stay_distinct_and_fit() -> None:
    left = bound_identity("a" * 300 + "1", 255)
    right = bound_identity("a" * 300 + "2", 255)
    assert len(left) == len(right) == 255
    assert left != right
    assert bound_identity("a" * 255, 255) == "a" * 255
