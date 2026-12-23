"""The labelled samples in tests/detection, and behaviour that a sample cannot show."""

from __future__ import annotations

import importlib
import json
from pathlib import Path

import pytest

from pqaudit import __version__
from pqaudit.aggregate import aggregate_report_files
from pqaudit.cbom import build_cbom
from pqaudit.codescan import scan_source_text
from pqaudit.filescan import scan_path
from pqaudit.inventory import split_location
from pqaudit.report import AuditReport, render_json
from pqaudit.risk import build_remediation_plan
from pqaudit.scan import ScanResult
from scripts.measure_detection import measure

# The number of labelled uses in each language when this was written. Fewer means that
# samples were deleted, which would make a drop in detection look like an improvement.
LABELLED = {
    "C#": 30, "C/C++": 68, "Go": 69, "Java": 105, "JavaScript/TypeScript": 63, "Kotlin": 7, "PHP": 22,
    "Python": 81, "Ruby": 19, "Rust": 35, "Solidity": 4, "Swift": 13,
}  # fmt: skip


def test_every_labelled_use_is_reported_and_nothing_else():
    scores = measure()
    assert {name: sorted(s.missed) for name, s in scores.items() if s.missed} == {}
    assert {name: sorted(s.false) for name, s in scores.items() if s.false} == {}
    assert set(scores) == set(LABELLED)
    for language, least in LABELLED.items():
        assert len(scores[language].found) >= least, language


def _found(name: str, text: str, **kwargs: bool) -> set[tuple[int, str]]:
    items = scan_source_text(Path(name), text, name, **kwargs)
    return {(int(i.location.rsplit(":", 1)[1]), i.finding.primitive) for i in items}


def test_syntax_this_python_cannot_read_costs_only_its_own_line():
    text = (
        "import hashlib\n"
        "def f(x):\n"
        "    try:\n"
        "        return hashlib.md5(x)\n"
        "    except ValueError, TypeError:\n"  # legal from Python 3.14 on
        "        return hashlib.sha1(x)\n"
        "# hashlib.md5(x) in a comment\n"
    )
    assert _found("a.py", text) == {(4, "MD5"), (6, "SHA-1")}


def test_inline_rust_tests_are_left_out_until_asked_for():
    text = (
        "fn run(d: &[u8]) { let h = md5::compute(d); }\n"
        "#[cfg(test)]\n"
        "mod tests {\n"
        "    fn t(d: &[u8]) { let h = md5::compute(d); }\n"
        "}\n"
    )
    assert _found("a.rs", text) == {(1, "MD5")}
    assert _found("a.rs", text, include_tests=True) == {(1, "MD5"), (4, "MD5")}


def test_android_and_integration_tests_count_as_tests(tmp_path: Path):
    body = 'class A { void f() throws Exception { java.security.MessageDigest.getInstance("MD5"); } }\n'
    for name in ("app/src/main/java/A.java", "app/src/androidTest/java/B.java", "core/SignIT.java"):
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body, encoding="utf-8")
    assert {i.location for i in scan_path(tmp_path)} == {"app/src/main/java/A.java:1"}
    assert len(scan_path(tmp_path, include_tests=True)) == 3


@pytest.mark.parametrize(
    ("name", "text"),
    [
        ("a.py", 'KEX = ["curve25519-sha256", "mlkem768x25519-sha256"]\n'),
        ("a.go", 'package a\nvar kex = []string{"curve25519-sha256", "mlkem768x25519-sha256"}\n'),
        ("a.js", 'const kex = ["curve25519-sha256", "mlkem768x25519-sha256"];\n'),
    ],
)
def test_ssh_key_exchange_names_in_code(name: str, text: str):
    assert {p for _, p in _found(name, text)} == {"X25519", "Hybrid X25519MLKEM768"}


@pytest.mark.parametrize(
    ("location", "source", "expected"),
    [
        ("src/app.py:12", "code", ("src/app.py", 12)),
        ("C:/src/app.py:12", "code", ("C:/src/app.py", 12)),
        ("server.pem#2", "certificate", ("server.pem#2", None)),
        ("example.org:443", "tls", ("example.org:443", None)),
        ("arn:aws:kms:eu-west-1:1:key/a:12", "cloud_iac", ("arn:aws:kms:eu-west-1:1:key/a:12", None)),
    ],
)
def test_split_location(location: str, source: str, expected: tuple[str, int | None]):
    assert split_location(location, source) == expected


def test_cbom_gives_the_line_and_aggregate_puts_it_back(tmp_path: Path):
    source = tmp_path / "app.py"
    source.write_text("import hashlib\nhashlib.md5(b'')\n", encoding="utf-8")
    plan = build_remediation_plan(scan_path(tmp_path))
    report = AuditReport(ScanResult("3", None, ()), 5.0, 9.0, plan)
    bom = build_cbom(report)
    assert bom["components"][0]["evidence"]["occurrences"][0]["location"] == "app.py"
    assert bom["components"][0]["evidence"]["occurrences"][0]["line"] == 2
    (tmp_path / "bom.json").write_text(json.dumps(bom), encoding="utf-8")
    (tmp_path / "audit.json").write_text(render_json(report), encoding="utf-8")
    from_bom = json.dumps(aggregate_report_files([str(tmp_path / "bom.json")]).to_dict())
    assert "app.py:2" in from_bom


def test_groundtruth_adapter_reads_the_cbom(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("PQAUDIT_SRC", str(Path(__file__).resolve().parent.parent))
    adapter = importlib.reload(importlib.import_module("scripts.groundtruth_adapter"))
    (tmp_path / "case").mkdir()
    (tmp_path / "case/test_app.py").write_text("import hashlib\nhashlib.md5(b'')\n", encoding="utf-8")
    assert adapter.VERSION == __version__
    assert adapter.scan(tmp_path, "python") == [
        {"file": "case/test_app.py", "line": 2, "family": "MD5", "raw_rule": "MD5"}
    ]
