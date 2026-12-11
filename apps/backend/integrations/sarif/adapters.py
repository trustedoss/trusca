# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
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
    is_block_opener,
    snippet_first_line,
    snippet_sha256,
    trivy_package_ref,
)
from .rules import RuleIdentity, RuleInfo, RuleTraits
from .severity import SEVERITY_RANK
from .text import as_dict, clean_display, clean_identity, scrub_urls
from .uris import normalize_dast_url

_GRYPE_VERSION = re.compile(r", version (\S{1,512}) was found ")
_MESSAGE_SCAN_CHARS = 8192
_HTTP_METHOD_MAX = 32
#: Terraform block keywords whose opener line is kept as a raw header input.
_TERRAFORM_KEYWORDS = frozenset(
    {"resource", "data", "module", "provider", "variable", "output", "locals", "terraform"}
)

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
    identity: RuleIdentity
    rule: RuleInfo
    traits: RuleTraits
    region: dict[str, object] = field(default_factory=dict)
    #: ``locations[0].message.text`` as received.
    location_message: str = ""
    #: ``locations[0].physicalLocation.artifactLocation.uri`` as received.
    artifact_uri: str = ""


def is_semgrep_secret(view: ResultView) -> bool:
    """Spec 6.8 for Semgrep: a CWE-798 tag or a ``secrets`` rule path segment."""
    return view.traits.cwe_798 or view.identity.has_secrets_segment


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
        return is_semgrep_secret(view)

    def uses_snippet_resource(self, check_type: str) -> bool:
        return check_type == "sast"


class CheckovAdapter(ToolAdapter):
    def is_secret_rule(self, view: ResultView) -> bool:
        return view.identity.has_checkov_secret_prefix

    def _header_line(self, view: ResultView) -> str:
        return snippet_first_line(as_dict(view.region.get("snippet")).get("text"))

    def resource_value(self, check_type: str, view: ResultView) -> str | None:
        if check_type != "iac":
            return None
        return checkov_block_header(self._header_line(view))

    def raw_inputs(self, view: ResultView) -> dict[str, object]:
        line = clean_identity(self._header_line(view))
        words = line.split(maxsplit=1)
        # Terraform only. Another language's block opener could hold anything.
        known = checkov_block_header(line) is not None or (
            bool(words) and words[0] in _TERRAFORM_KEYWORDS and is_block_opener(line)
        )
        return {"iac_header_line": scrub_urls(line)} if known else {}


class TrivyAdapter(ToolAdapter):
    def is_secret_rule(self, view: ResultView) -> bool:
        # The "secret" tag is covered by the all-tools rule.
        return view.traits.named_secret

    def tool_severity(self, rule: RuleInfo) -> str | None:
        # Trivy repeats its own severity as a rule tag. This is what keeps
        # UNKNOWN (``security-severity`` "0.0") from being read off ``level``.
        found = [name for name in SEVERITY_RANK if name.upper() in rule.tag_words]
        return found[0] if found else None

    def _location_message(self, view: ResultView) -> str:
        return scrub_urls(clean_identity(view.location_message))

    def package_identity(self, view: ResultView) -> PackageIdentity | None:
        package = trivy_package_ref(self._location_message(view))
        reference = view.identity.vulnerability_ref
        if package is None or not reference:
            return None
        return PackageIdentity(PACKAGE_KIND_REF, package, reference)

    def raw_inputs(self, view: ResultView) -> dict[str, object]:
        message = self._location_message(view)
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
        reference = view.identity.grype_vulnerability_ref(chosen[1], chosen[2])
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
    "is_semgrep_secret",
    "is_snippet_gate",
    "snippet_sha256",
]
