# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The Python SDK packaging steps that run at release time.

The SDK itself is generated in the release workflow, which needs a JVM and the
network. These tests run the two steps that are ours: patching the generated
pyproject.toml, and the ``trusca_client`` alias for the package renamed to
``bomlens_portal_client`` in 0.27.0.

``generator_pyproject.toml`` is the pyproject.toml openapi-generator 7.25.0
wrote for the 0.26.0 wheel, with the package and title renamed the way the
generator renames them, so the patch is checked against the generator's own
text rather than against text this repository wrote.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
import tomllib
from pathlib import Path

_REPO = Path(__file__).resolve().parents[4]
_SDK = _REPO / "tools" / "python-sdk"
_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "python_sdk"


def _patch(path: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(_SDK / "patch_pyproject.py"), str(path)],
        capture_output=True,
        text=True,
        check=False,
    )


def test_the_patched_pyproject_names_the_product_and_both_packages(tmp_path: Path) -> None:
    target = tmp_path / "pyproject.toml"
    shutil.copy(_FIXTURE / "generator_pyproject.toml", target)

    result = _patch(target)

    assert result.returncode == 0, result.stderr
    project = tomllib.loads(target.read_text(encoding="utf-8"))
    assert project["project"]["description"].startswith(
        "Official Python client for the BomLens Portal REST API"
    )
    assert project["project"]["authors"] == [{"name": "BomLens Portal contributors"}]
    assert project["project"]["urls"]["Repository"] == "https://github.com/bomlens/bomlens-portal"
    assert project["tool"]["setuptools"]["packages"]["find"]["include"] == [
        "bomlens_portal_client*",
        "trusca_client*",
    ]


def test_the_patch_refuses_a_generator_that_writes_its_own_setuptools_table(
    tmp_path: Path,
) -> None:
    target = tmp_path / "pyproject.toml"
    text = (_FIXTURE / "generator_pyproject.toml").read_text(encoding="utf-8")
    target.write_text(text + "\n[tool.setuptools]\nzip-safe = false\n", encoding="utf-8")

    result = _patch(target)

    assert result.returncode == 1
    assert "[tool.setuptools]" in result.stderr


def test_generate_builds_the_new_package_and_ships_the_alias() -> None:
    script = (_SDK / "generate.sh").read_text(encoding="utf-8")
    assert "--package-name bomlens_portal_client \\" in script
    assert 'cp "$HERE/trusca_client_alias.py" "$OUT/trusca_client/__init__.py"' in script


def _fake_client(root: Path) -> None:
    """A two-module stand-in for the generated package."""
    pkg = root / "bomlens_portal_client"
    (pkg / "models").mkdir(parents=True)
    (pkg / "__init__.py").write_text(
        "from bomlens_portal_client.models.login_request import LoginRequest\n"
        "__all__ = ['LoginRequest']\n",
        encoding="utf-8",
    )
    (pkg / "models" / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "models" / "login_request.py").write_text(
        "class LoginRequest:\n    pass\n", encoding="utf-8"
    )
    # Not imported by the package's __init__, the way rarely used generated
    # modules are reached only by their dotted path.
    (pkg / "models" / "lazy.py").write_text("VALUE = 1\n", encoding="utf-8")
    # The same at the top level, where only the alias's own __path__ can find it.
    (pkg / "lazy_top.py").write_text("VALUE = 2\n", encoding="utf-8")
    alias = root / "trusca_client"
    alias.mkdir()
    shutil.copy(_SDK / "trusca_client_alias.py", alias / "__init__.py")


_CHECK = """
import warnings
with warnings.catch_warnings(record=True) as caught:
    warnings.simplefilter("always")
    import trusca_client
assert [w.category.__name__ for w in caught] == ["DeprecationWarning"], caught
assert "bomlens_portal_client" in str(caught[0].message)
import bomlens_portal_client
from trusca_client.models.login_request import LoginRequest as Old
from bomlens_portal_client.models.login_request import LoginRequest as New
assert Old is New, "the alias loaded a second copy of the module"
assert trusca_client.LoginRequest is New
from trusca_client.models.lazy import VALUE
assert VALUE == 1
from trusca_client.lazy_top import VALUE as TOP
assert TOP == 2
print("ok")
"""


def test_the_alias_re_exports_the_same_objects(tmp_path: Path) -> None:
    _fake_client(tmp_path)

    result = subprocess.run(
        [sys.executable, "-c", _CHECK],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
    )

    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "ok"


def test_the_alias_imports_only_the_new_package() -> None:
    """The alias is copied as is into the wheel; it must need nothing else."""
    source = (_SDK / "trusca_client_alias.py").read_text(encoding="utf-8")
    imports = [
        line.split()[1] for line in source.splitlines() if line.startswith(("import ", "from "))
    ]
    assert set(imports) == {"sys", "warnings", "bomlens_portal_client"}
