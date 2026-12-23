"""`audit --baseline`, and the planning horizon with its reason."""

from __future__ import annotations

from datetime import date
import json
from pathlib import Path

import pytest

from pqaudit.cli import main
from pqaudit.config import load_config
from pqaudit.diff import diff_reports, load_report
from pqaudit.mcp import handle_mcp_request
from pqaudit.risk import ORG_PROFILES, resolve_horizon, years_to_planning_deadline


@pytest.fixture
def project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("SOURCE_DATE_EPOCH", "1798761600")  # 1 January 2027
    (tmp_path / "src").mkdir()
    (tmp_path / "src/app.py").write_text(
        "import hashlib\n\n\ndef f(x):\n    return hashlib.md5(x)\n", encoding="utf-8"
    )
    return tmp_path


def _audit(*extra: str) -> int:
    return main(["audit", "--no-env", "--path", "src", *extra])


def _baseline() -> str:
    assert _audit("--format", "json", "--output", "base.json") == 0
    return "base.json"


def test_an_old_finding_does_not_fail_the_build_and_a_new_one_does(project: Path, capsys):
    assert _audit("--fail-on", "p2") == 2
    base = _baseline()
    assert _audit("--fail-on", "p2", "--baseline", base) == 0
    assert "0 new, 0 worse, 0 better, 0 resolved, 1 unchanged" in capsys.readouterr().out
    app = project / "src/app.py"
    app.write_text(app.read_text() + "\n\ndef g(x):\n    return hashlib.sha1(x)\n", encoding="utf-8")
    assert _audit("--fail-on", "p2", "--baseline", base) == 2
    out = capsys.readouterr().out
    assert "New since baseline (1):" in out and "SHA-1 at app.py:9" in out


def test_moving_a_line_does_not_make_a_finding_new(project: Path, capsys):
    base = _baseline()
    app = project / "src/app.py"
    app.write_text("# one\n# two\n# three\n" + app.read_text(), encoding="utf-8")
    assert _audit("--fail-on", "p3", "--baseline", base) == 0
    assert "0 new, 0 worse, 0 better, 0 resolved, 1 unchanged" in capsys.readouterr().out


def test_a_second_use_of_the_same_kind_is_new_and_is_the_one_named(project: Path, capsys):
    base = _baseline()
    app = project / "src/app.py"
    old = app.read_text()
    app.write_text(old.replace("\n\n\n", "\nA = hashlib.md5(b'')\n\n\n", 1), encoding="utf-8")
    assert _audit("--fail-on", "p3", "--baseline", base) == 2
    assert "MD5 at app.py:2" in capsys.readouterr().out


def test_policy_counts_only_what_is_new(project: Path):
    base = _baseline()
    assert _audit("--policy", "cnsa-2.0") == 2
    assert _audit("--policy", "cnsa-2.0", "--baseline", base) == 0
    (project / "src/new.py").write_text("import hashlib\nhashlib.sha1(b'')\n", encoding="utf-8")
    assert _audit("--policy", "cnsa-2.0", "--baseline", base) == 2


def test_reports_say_what_is_new(project: Path, capsys):
    base = _baseline()
    (project / "src/new.py").write_text("import hashlib\nhashlib.sha1(b'')\n", encoding="utf-8")
    capsys.readouterr()
    _audit("--baseline", base, "--format", "json")
    diff = json.loads(capsys.readouterr().out)["baseline"]
    assert diff["counts"]["added"] == 1 and diff["added"][0]["location"] == "new.py:2"
    _audit("--baseline", base, "--format", "sarif")
    results = json.loads(capsys.readouterr().out)["runs"][0]["results"]
    states = {r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]: r["baselineState"] for r in results}
    assert states == {"app.py": "unchanged", "new.py": "new"}
    _audit("--baseline", base, "--format", "markdown")
    assert "| SHA-1 | P0 | `new.py:2` |" in capsys.readouterr().out


def test_a_baseline_from_another_version_is_pointed_out(project: Path, capsys):
    base = _baseline()
    data = json.loads(Path(base).read_text())
    data["version"] = "1.0.5"
    Path(base).write_text(json.dumps(data), encoding="utf-8")
    assert _audit("--baseline", base) == 0
    assert "was written by pqaudit 1.0.5" in capsys.readouterr().err


@pytest.mark.parametrize("text", ["not json", "[]", "{}", '{"remediation_plan": [1]}', "[" * 100_000])
def test_a_file_that_is_no_report_is_refused(project: Path, capsys, text: str):
    Path("bad.json").write_text(text, encoding="utf-8")
    with pytest.raises(ValueError):
        load_report("bad.json")
    assert _audit("--baseline", "bad.json") == 2
    assert _audit("--baseline", "missing.json") == 2
    assert "bad.json" in capsys.readouterr().err


def _report(lines: list[int]) -> dict:
    return {
        "remediation_plan": [
            {
                "priority": "P1",
                "discovery": {"source": "code", "location": f"a.py:{n}", "finding": {"primitive": "RSA"}},
            }
            for n in lines
        ]
    }


def test_many_uses_in_one_file_stay_fast_and_are_counted_right():
    result = diff_reports(_report(list(range(1, 3001))), _report(list(range(5001, 8003))))
    assert len(result.added) == 2 and not result.resolved and result.unchanged_count == 3000


def test_a_port_is_not_a_line():
    def endpoint(port: int) -> dict:
        report = _report([1])
        report["remediation_plan"][0]["discovery"].update(source="tls", location=f"example.org:{port}")
        return report

    result = diff_reports(endpoint(443), endpoint(8443))
    assert len(result.added) == 1 and len(result.resolved) == 1


# --- planning horizon ---


def test_default_horizon_is_the_time_left_until_2035():
    assert years_to_planning_deadline(date(2026, 12, 31)) == 9
    assert years_to_planning_deadline(date(2035, 6, 1)) == 0
    assert years_to_planning_deadline(date(2040, 1, 1)) == 0
    assert resolve_horizon(12.0) == (12.0, "set for this run")


def test_every_report_gives_the_horizon_and_its_reason(project: Path, capsys):
    _audit()
    out = capsys.readouterr().out
    assert "quantum horizon 8y" in out and "the years left until 2035" in out
    _audit("--format", "json")
    parameters = json.loads(capsys.readouterr().out)["parameters"]
    assert parameters["quantum_horizon_years"] == 8
    assert "NIST IR 8547" in parameters["quantum_horizon_reason"]
    _audit("--format", "markdown")
    assert "- **Planning horizon (Z):** `8` years, the years left until 2035" in capsys.readouterr().out


@pytest.mark.parametrize(
    ("args", "config", "years", "reason"),
    [
        (["--horizon", "12"], "", 12, "set with --horizon"),
        (["--org-profile", "gov-defense"], "", 5, "set by the `gov-defense` profile"),
        ([], "[audit]\nquantum_horizon_years = 11\n", 11, "set in the configuration file"),
        ([], '[audit]\norg_profile = "enterprise"\n', 8, "set by the `enterprise` profile"),
    ],
)
def test_where_a_horizon_comes_from(project: Path, capsys, args, config, years, reason):
    Path("pqaudit.toml").write_text(config, encoding="utf-8")
    _audit("--config", "pqaudit.toml", "--format", "json", *args)
    parameters = json.loads(capsys.readouterr().out)["parameters"]
    assert (parameters["quantum_horizon_years"], parameters["quantum_horizon_reason"]) == (years, reason)


def test_config_without_a_horizon_has_none(project: Path):
    Path("pqaudit.toml").write_text("[audit]\n", encoding="utf-8")
    assert load_config("pqaudit.toml").quantum_horizon_years is None
    assert ORG_PROFILES["smb"].quantum_horizon_years == 8


def test_mcp_uses_the_same_default(project: Path):
    request = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": "audit_path", "arguments": {"path": "src"}},
    }
    answer = handle_mcp_request(request)
    assert '"quantum_horizon_years": 8.0' in json.dumps(answer).replace('\\"', '"')


def test_the_same_file_name_under_two_paths_is_two_findings(project: Path, capsys):
    (project / "lib").mkdir()
    (project / "lib/app.py").write_text((project / "src/app.py").read_text(), encoding="utf-8")
    main(["audit", "--no-env", "--path", "src", "--path", "lib", "--format", "json"])
    plan = json.loads(capsys.readouterr().out)["remediation_plan"]
    assert sorted(e["discovery"]["location"] for e in plan) == ["lib/app.py:5", "src/app.py:5"]


def test_uses_are_matched_to_the_nearest_line_and_not_in_order():
    result = diff_reports(_report([10, 50]), _report([3, 12, 52]))
    assert [c.location for c in result.added] == ["a.py:3"]
