# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""How the product names itself in what it produces.

SBOM and VEX documents, SARIF, outbound User-Agent headers, webhook payloads,
export file names and notification titles all carry the product name. They
read it from here so one rename changes every output at once.

The product was called TRUSCA before 0.27.0. Documents written by those
releases carry the ``trusca:`` property namespace. Nothing reads our own
properties back by their full name today (the conformance checks match the
suffix), but code that does must accept both namespaces, through
:func:`property_names`, so an SBOM produced by an earlier release keeps its
meaning.
"""

from __future__ import annotations

from typing import Final

#: The product name people read: SBOM tool name, SARIF driver, PR comment
#: headings, notification titles, the OpenAPI title.
PRODUCT_NAME: Final = "BomLens Portal"

#: The vendor recorded next to :data:`PRODUCT_NAME` in SBOM and VEX tool entries.
PRODUCT_VENDOR: Final = "BomLens"

#: The machine identifier: file names, the ``source`` field of outbound
#: payloads, the SPDX creator tool identifier, the property namespace.
PRODUCT_ID: Final = "bomlens-portal"

#: The token form of the product name used in the User-Agent header.
USER_AGENT_PRODUCT: Final = "BomLens-Portal"

#: Where a reader of an output can find the product.
PRODUCT_URL: Final = "https://github.com/bomlens/bomlens-portal"

#: Property namespace written into CycloneDX documents.
PROPERTY_NAMESPACE: Final = PRODUCT_ID

#: Property namespace written by releases before 0.27.0.
LEGACY_PROPERTY_NAMESPACE: Final = "trusca"


def property_name(local_name: str) -> str:
    """The namespaced CycloneDX property name we write for ``local_name``."""
    return f"{PROPERTY_NAMESPACE}:{local_name}"


def property_names(local_name: str) -> frozenset[str]:
    """Every name ``local_name`` has been written under, current and legacy."""
    return frozenset(
        {
            property_name(local_name),
            f"{LEGACY_PROPERTY_NAMESPACE}:{local_name}",
        }
    )


def user_agent(component: str) -> str:
    """The User-Agent for an outbound request made by ``component``."""
    return f"{USER_AGENT_PRODUCT}/{component} (+{PRODUCT_URL})"


def spdx_tool_creator(version: str) -> str:
    """The SPDX ``Tool:`` creator / annotator value for this product version."""
    return f"Tool: {PRODUCT_ID}-{version}"


__all__ = [
    "LEGACY_PROPERTY_NAMESPACE",
    "PRODUCT_ID",
    "PRODUCT_NAME",
    "PRODUCT_URL",
    "PRODUCT_VENDOR",
    "PROPERTY_NAMESPACE",
    "USER_AGENT_PRODUCT",
    "property_name",
    "property_names",
    "spdx_tool_creator",
    "user_agent",
]
