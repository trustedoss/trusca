# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Deprecated alias: ``trusca_client`` is now ``bomlens_portal_client``.

The SDK package was renamed in 0.27.0. This module is copied into the
generated package as ``trusca_client/__init__.py`` by generate.sh so scripts
written against earlier releases keep importing. It re-exports the new
package and registers every loaded ``bomlens_portal_client.*`` module under
the old name as well, so ``from trusca_client.models.x import Y`` returns the
same class object as ``from bomlens_portal_client.models.x import Y`` and
``isinstance`` checks agree across the two names.

Import ``bomlens_portal_client`` instead. This alias will be removed in a later
release.
"""

import sys
import warnings

import bomlens_portal_client as _new
from bomlens_portal_client import *  # noqa: F403

_OLD_NAME = __name__
_NEW_NAME = _new.__name__

warnings.warn(
    f"{_OLD_NAME} is deprecated; import {_NEW_NAME} instead. "
    f"The {_OLD_NAME} alias will be removed in a later release.",
    DeprecationWarning,
    stacklevel=2,
)

for _name, _module in list(sys.modules.items()):
    if _name.startswith(_NEW_NAME + "."):
        _alias = _OLD_NAME + _name[len(_NEW_NAME) :]
        sys.modules.setdefault(_alias, _module)
        if _alias.count(".") == 1:
            globals().setdefault(_alias.rsplit(".", 1)[1], _module)

# A submodule the new package does not import eagerly is found through the new
# package's directory, so the old dotted path still resolves.
__path__ = list(_new.__path__)
__all__ = list(getattr(_new, "__all__", []))
