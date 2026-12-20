"""pyproject.toml parsing must not depend on the interpreter running pqaudit.

Python 3.10 has no tomllib. The original fallback matched every quoted string
in the file, so keywords, classifiers, URLs, filenames and the author's name all
became "dependencies". pqaudit's own manifest yielded 41 of them, one being
`cryptography` -- which made the zero-dependency tool report a dependency on a
crypto library, and made the same tree score differently on 3.10 than on 3.11+.
"""

import pytest

from pqaudit.filescan import _fallback_pyproject_deps

NOISE = """
[project]
name = "svc"
description = "Zero-dependency cryptography auditor"
keywords = ["cryptography", "rsa", "ml-kem", "pycryptodome"]
classifiers = ["Topic :: Security :: Cryptography", "License :: OSI Approved"]
authors = [{name = "A. Person", email = "a@example.com"}]
license = "Apache-2.0"
readme = "README.md"
dependencies = []

[project.urls]
Homepage = "https://example.com/cryptography"
"""

REAL = """
[project]
keywords = ["cryptography"]
dependencies = [
    "cryptography>=41.0",
    "pyjwt[crypto]==2.3.0",
    "requests",
]

[project.optional-dependencies]
dev = ["pytest", "pynacl>=1.5"]
"""

POETRY = """
[tool.poetry.dependencies]
python = "^3.10"
cryptography = "^41.0"
paramiko = "*"

[tool.poetry.dev-dependencies]
pytest = "^7"

[tool.poetry.group.test.dependencies]
pynacl = "^1.5"
"""


def test_keywords_and_metadata_are_not_dependencies():
    assert _fallback_pyproject_deps(NOISE) == []


def test_real_dependencies_are_still_found():
    assert set(_fallback_pyproject_deps(REAL)) == {
        "cryptography", "pyjwt", "requests", "pytest", "pynacl",
    }


def test_poetry_tables_including_groups():
    found = set(_fallback_pyproject_deps(POETRY))
    assert found == {"cryptography", "paramiko", "pytest", "pynacl"}
    assert "python" not in found, "the interpreter constraint is not a dependency"


def test_pqaudit_declares_no_runtime_dependency_of_its_own():
    """The zero-dependency claim, checked through the same code path users hit."""
    from pathlib import Path

    root = Path(__file__).resolve().parent.parent
    found = set(_fallback_pyproject_deps((root / "pyproject.toml").read_text(encoding="utf-8")))
    assert "cryptography" not in found
    assert found <= {"pytest", "mkdocs-material"}, f"unexpected declared deps: {found}"


@pytest.mark.parametrize("blob", [NOISE, REAL, POETRY])
def test_agrees_with_tomllib_where_tomllib_exists(blob):
    """On 3.11+ the two paths must not disagree, or results vary by interpreter."""
    tomllib = pytest.importorskip("tomllib")
    data = tomllib.loads(blob)
    project = data.get("project", {})
    expected = list(project.get("dependencies", []) or [])
    for group in (project.get("optional-dependencies", {}) or {}).values():
        expected.extend(group or [])
    poetry = (data.get("tool", {}) or {}).get("poetry", {}) or {}
    for section in ("dependencies", "dev-dependencies"):
        expected.extend(k for k in (poetry.get(section, {}) or {}) if k != "python")
    for group in (poetry.get("group", {}) or {}).values():
        expected.extend(k for k in (group.get("dependencies", {}) or {}) if k != "python")

    def norm(req):
        import re
        m = re.match(r"\s*([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)", req)
        return m.group(1) if m else req

    assert set(_fallback_pyproject_deps(blob)) == {norm(r) for r in expected}
