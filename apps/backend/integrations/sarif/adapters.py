# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 TRUSCA contributors
"""Per-tool behaviour: secret rules, severity, identity and message handling.

The base class is the generic SARIF adapter. A subclass overrides only what the
P1-0 investigation showed the tool does differently.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .fingerprint import (
    PACKAGE_KIND_PURL,
    PACKAGE_KIND_REF,
    checkov_block_header,
    grype_vulnerability_id,
    is_block_opener,
    normalize_vulnerability_ref,
    snippet_first_line,
    snippet_sha256,
    trivy_package_ref,
)
from .rules import RuleInfo
from .severity import SEVERITY_RANK
from .text import as_dict, clean_display, clean_identity
from .uris import normalize_dast_url

_RULE_ID_SEGMENTS = re.compile(r"[./]")
_GRYPE_VERSION = re.compile(r", version (\S{1,512}) was found ")
_MESSAGE_SCAN_CHARS = 8192
_HTTP_METHOD_MAX = 32

WARNING_AMBIGUOUS_PURL = "ambiguous_purl"
WARNING_PACKAGE_IDENTITY_MISSING = "package_identity_missing"


@dataclass(frozen=True)
class PackageIdentity:
    kind: str
    value: str
    vulnerability_ref: str
    ambiguous: bool = False


@dataclass(frozen=True)
class ResultView:
    """The parts of one result that adapters read."""

    result: dict[str, object]
    rule_id: str
    rule: RuleInfo
    region: dict[str, object] = field(default_factory=dict)
    #: ``locations[0].message.text`` as received.
    location_message: str = ""


class ToolAdapter:
    """Generic SARIF."""

    def is_secret_rule(self, view: ResultView) -> bool:
        """Tool-specific part of the spec 6.8 catalog."""
        return False

    def tool_severity(self, rule: RuleInfo) -> str | None:
        """A severity the tool states outside ``security-severity``."""
        return None

    def package_identity(self, view: ResultView) -> PackageIdentity | None:
        """Package identity for the SCA and container formula."""
        return None

    def resource_value(self, check_type: str, view: ResultView) -> str | None:
        """``resource_key`` for a ``resource`` fingerprint, or ``None``."""
        return None

    def uses_snippet_resource(self, check_type: str) -> bool:
        """Whether the snippet hash is the resource value for this gate."""
        return False

    def message_override(self, view: ResultView) -> str | None:
        """A replacement for ``message.text``."""
        return None

    def raw_inputs(self, view: ResultView) -> dict[str, object]:
        """Values before processing. Called for non-secret results only."""
        return {}


class GitleaksAdapter(ToolAdapter):
    def is_secret_rule(self, view: ResultView) -> bool:
        return True


class SemgrepAdapter(ToolAdapter):
    def is_secret_rule(self, view: ResultView) -> bool:
        if view.rule.secret_markers[1]:
            return True
        return "secrets" in _RULE_ID_SEGMENTS.split(view.rule_id.lower())

    def uses_snippet_resource(self, check_type: str) -> bool:
        return check_type == "sast"


class CheckovAdapter(ToolAdapter):
    def is_secret_rule(self, view: ResultView) -> bool:
        return view.rule_id.upper().startswith("CKV_SECRET_")

    def _header_line(self, view: ResultView) -> str:
        return snippet_first_line(as_dict(view.region.get("snippet")).get("text"))

    def resource_value(self, check_type: str, view: ResultView) -> str | None:
        if check_type != "iac":
            return None
        return checkov_block_header(self._header_line(view))

    def raw_inputs(self, view: ResultView) -> dict[str, object]:
        line = clean_identity(self._header_line(view))
        return {"iac_header_line": line} if line and is_block_opener(line) else {}


class TrivyAdapter(ToolAdapter):
    def is_secret_rule(self, view: ResultView) -> bool:
        # The "secret" tag is covered by the all-tools rule.
        return view.rule.name == "Secret"

    def tool_severity(self, rule: RuleInfo) -> str | None:
        # Trivy repeats its own severity as a rule tag. This is what keeps
        # UNKNOWN (``security-severity`` "0.0") from being read off ``level``.
        found = [name for name in SEVERITY_RANK if name.upper() in rule.tag_words]
        return found[0] if found else None

    def package_identity(self, view: ResultView) -> PackageIdentity | None:
        package = trivy_package_ref(clean_identity(view.location_message))
        reference = normalize_vulnerability_ref(view.rule_id)
        if package is None or not reference:
            return None
        return PackageIdentity(PACKAGE_KIND_REF, package, reference)

    def raw_inputs(self, view: ResultView) -> dict[str, object]:
        message = clean_identity(view.location_message)
        return {"location_message": message} if message else {}


class GrypeAdapter(ToolAdapter):
    def package_identity(self, view: ResultView) -> PackageIdentity | None:
        purls = view.rule.purls
        if not purls:
            return None
        ambiguous = False
        chosen = purls[0]
        value = chosen[0]
        if len(purls) > 1:
            text = as_dict(view.result.get("message")).get("text")
            match = (
                _GRYPE_VERSION.search(text[:_MESSAGE_SCAN_CHARS]) if isinstance(text, str) else None
            )
            matching = view.rule.purls_by_version.get(match.group(1), []) if match else []
            if len(matching) == 1:
                chosen = matching[0]
                value = chosen[0]
            else:
                ambiguous = True
                value = view.rule.joined_purls
        vulnerability_id = grype_vulnerability_id(view.rule_id, chosen[1], chosen[2])
        reference = normalize_vulnerability_ref(vulnerability_id)
        if not reference:
            return None
        return PackageIdentity(PACKAGE_KIND_PURL, value, reference, ambiguous)

    def message_override(self, view: ResultView) -> str | None:
        # grype messages carry absolute paths of the scan machine.
        return view.rule.short_description or "Vulnerable package (tool message removed)"

    def raw_inputs(self, view: ResultView) -> dict[str, object]:
        value = view.rule.raw_purl_input
        return {} if value is None else {"purl": value}


class ZapAdapter(ToolAdapter):
    def resource_value(self, check_type: str, view: ResultView) -> str | None:
        if check_type != "dast":
            return None
        method = clean_display(
            as_dict(view.result.get("webRequest")).get("method"), _HTTP_METHOD_MAX
        )
        method = method.strip().upper()
        if not method:
            return None
        locations = view.result.get("locations")
        first = locations[0] if isinstance(locations, list) and locations else None
        uri = as_dict(as_dict(as_dict(first).get("physicalLocation")).get("artifactLocation")).get(
            "uri"
        )
        url = normalize_dast_url(uri) if isinstance(uri, str) else ""
        return f"{method} {url}" if url else None


_GENERIC = ToolAdapter()

ADAPTERS: dict[str, ToolAdapter] = {
    "gitleaks": GitleaksAdapter(),
    "semgrep": SemgrepAdapter(),
    "checkov": CheckovAdapter(),
    "trivy": TrivyAdapter(),
    "grype": GrypeAdapter(),
    "zap": ZapAdapter(),
}


def adapter_for(tool_family: str) -> ToolAdapter:
    return ADAPTERS.get(tool_family, _GENERIC)


def is_snippet_gate(check_type: str) -> bool:
    """Gates whose non-secret results keep ``snippet_sha256``."""
    return check_type in ("sast", "iac")


__all__ = [
    "ADAPTERS",
    "WARNING_AMBIGUOUS_PURL",
    "WARNING_PACKAGE_IDENTITY_MISSING",
    "PackageIdentity",
    "ResultView",
    "ToolAdapter",
    "adapter_for",
    "is_snippet_gate",
    "snippet_sha256",
]
