"""The tool prints severities as P0/P1/P2/P3, so --fail-on must accept that casing.

Before this fix, `--fail-on P0` -- the form copied straight off the tool's own
output ("Summary: P0=3", "[P0 (Immediate)]") -- died with an argparse error.
In CI that reads as a broken pipeline rather than a failed gate.

Four subcommands expose the flag: audit, diff, pcap and aggregate.
"""

import pytest

from pqaudit.cli import main

FAIL_ON_SUBCOMMANDS = ("audit", "diff", "pcap", "aggregate")


@pytest.fixture()
def weak_tree(tmp_path):
    (tmp_path / "app.py").write_text(
        "import hashlib\n\n\ndef f(b):\n    return hashlib.md5(b).hexdigest()\n",
        encoding="utf-8",
    )
    return tmp_path


@pytest.fixture()
def clean_tree(tmp_path):
    (tmp_path / "ok.py").write_text("print(1)\n", encoding="utf-8")
    return tmp_path


@pytest.mark.parametrize("level", ["p0", "P0", "p1", "P1", "p3", "P3"])
def test_audit_gate_fires_in_either_casing(weak_tree, capsys, level):
    """An MD5 finding trips every threshold, whichever casing is typed."""
    assert main(["audit", "--no-env", "--path", str(weak_tree), "--fail-on", level]) == 2
    capsys.readouterr()


@pytest.mark.parametrize("level", ["p0", "P0"])
def test_clean_tree_passes_the_gate_in_either_casing(clean_tree, capsys, level):
    assert main(["audit", "--no-env", "--path", str(clean_tree), "--fail-on", level]) == 0
    capsys.readouterr()


@pytest.mark.parametrize("sub", FAIL_ON_SUBCOMMANDS)
def test_no_subcommand_rejects_uppercase_as_an_invalid_choice(sub, tmp_path, capsys):
    """Every parser carrying the flag accepts P0; failures must be for other reasons.

    diff/pcap/aggregate need inputs this test does not supply, so they may still
    exit non-zero -- what must never appear is argparse's "invalid choice".
    """
    try:
        main([sub, "--fail-on", "P0", str(tmp_path)])
    except SystemExit:
        pass
    except Exception:  # noqa: BLE001 - missing inputs are fine here
        pass
    captured = capsys.readouterr()
    assert "invalid choice" not in (captured.err + captured.out)


def test_an_invalid_level_is_still_rejected(weak_tree, capsys):
    """Case-insensitivity must not turn into accepting anything."""
    with pytest.raises(SystemExit) as exc:
        main(["audit", "--no-env", "--path", str(weak_tree), "--fail-on", "P9"])
    assert exc.value.code == 2
    assert "invalid choice" in capsys.readouterr().err
