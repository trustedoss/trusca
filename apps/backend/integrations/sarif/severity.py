# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Severity normalization (plan, "심각도 정규화")."""

from __future__ import annotations

from decimal import ROUND_DOWN, Decimal, InvalidOperation

from models.scan import VULN_SEVERITY_VALUES

#: Rank 0 is the most severe. The order of the database enum.
SEVERITY_RANK: dict[str, int] = {name: i for i, name in enumerate(VULN_SEVERITY_VALUES)}

#: SARIF ``level`` fallback. ``level`` alone never yields ``critical``.
LEVEL_SEVERITY: dict[str, str] = {
    "error": "high",
    "warning": "medium",
    "note": "low",
    "none": "info",
}

DEFAULT_SARIF_LEVEL = "warning"

#: ``(lower bound, severity)`` on ``security-severity``, highest first.
SECURITY_SEVERITY_BANDS: tuple[tuple[Decimal, str], ...] = (
    (Decimal("9.0"), "critical"),
    (Decimal("7.0"), "high"),
    (Decimal("4.0"), "medium"),
    (Decimal("0.1"), "low"),
)

#: Where a severity came from. Not a database column.
SOURCE_SECURITY_SEVERITY = "security_severity"
SOURCE_TOOL = "tool_property"
SOURCE_LEVEL = "level"
SOURCE_RULE_LEVEL = "rule_level"
SOURCE_DEFAULT_LEVEL = "default_level"


def parse_security_severity(value: object) -> Decimal | None:
    """A ``NUMERIC(3,1)`` value in 0..10, or ``None``."""
    if isinstance(value, bool) or not isinstance(value, str | int | float):
        return None
    if isinstance(value, int) and not 0 <= value <= 10:
        return None
    # Length first: a rule's huge string must not be copied once per result.
    if isinstance(value, str) and len(value) > 32:
        return None
    text = str(value).strip()
    try:
        number = Decimal(text)
    except InvalidOperation:
        return None
    if not number.is_finite() or not 0 <= number <= 10:
        return None
    # Truncating keeps the stored value on the same side of every band edge.
    return number.quantize(Decimal("0.1"), rounding=ROUND_DOWN)


def severity_from_score(score: Decimal | None) -> str | None:
    if score is None:
        return None
    for lower, severity in SECURITY_SEVERITY_BANDS:
        if score >= lower:
            return severity
    return None


def resolve_level(result_level: object, rule_level: object) -> tuple[str, str]:
    """``(level, source)``: result, then the rule default, then ``warning``."""
    if isinstance(result_level, str) and result_level in LEVEL_SEVERITY:
        return result_level, SOURCE_LEVEL
    if isinstance(rule_level, str) and rule_level in LEVEL_SEVERITY:
        return rule_level, SOURCE_RULE_LEVEL
    return DEFAULT_SARIF_LEVEL, SOURCE_DEFAULT_LEVEL


__all__ = [
    "DEFAULT_SARIF_LEVEL",
    "LEVEL_SEVERITY",
    "SECURITY_SEVERITY_BANDS",
    "SEVERITY_RANK",
    "SOURCE_DEFAULT_LEVEL",
    "SOURCE_LEVEL",
    "SOURCE_RULE_LEVEL",
    "SOURCE_SECURITY_SEVERITY",
    "SOURCE_TOOL",
    "parse_security_severity",
    "resolve_level",
    "severity_from_score",
]
