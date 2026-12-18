import contextlib
import io
import json
from pathlib import Path
import tempfile

from pqaudit.cli import main
from pqaudit.diff import diff_reports, render_diff_json, render_diff_markdown, render_diff_text


def _make_report(entries: list[tuple[str, str, str, str]]) -> dict:
    plan = []
    summary = {"P0": 0, "P1": 0, "P2": 0, "P3": 0, "OK": 0}
    for prio, source, loc, prim in entries:
        summary[prio] += 1
        plan.append({
            "priority": prio,
            "discovery": {
                "source": source,
                "location": loc,
                "primitive": prim.lower(),
                "detail": f"{prim} at {loc}",
                "finding": {"primitive": prim},
            },
        })
    return {"summary": summary, "remediation_plan": plan}


def test_diff_reports_tracks_resolved_added_improved_regressed():
    baseline = _make_report([
        ("P0", "config", "nginx.conf", "SHA-1"),
        ("P1", "ssh_key", "id_rsa.pub", "RSA"),
        ("P2", "manifest", "requirements.txt (aes)", "AES-128"),
        ("P1", "config", "sshd_config", "ECDH"),
    ])
    current = _make_report([
        # SHA-1 resolved (removed)
        ("P2", "ssh_key", "id_rsa.pub", "RSA"),  # Improved P1 -> P2
        ("P0", "manifest", "requirements.txt (aes)", "AES-128"),  # Regressed P2 -> P0
        ("P1", "config", "sshd_config", "ECDH"),  # Unchanged
        ("P0", "certificate", "new.pem", "MD5"),  # Added
    ])

    diff = diff_reports(baseline, current)
    assert len(diff.resolved) == 1
    assert diff.resolved[0].primitive == "SHA-1"
    assert len(diff.improved) == 1
    assert diff.improved[0].primitive == "RSA"
    assert len(diff.regressed) == 1
    assert diff.regressed[0].primitive == "AES-128"
    assert len(diff.added) == 1
    assert diff.added[0].primitive == "MD5"
    assert diff.unchanged_count == 1
    assert diff.has_regressions is True

    text = render_diff_text(diff)
    assert "Resolved: 1" in text
    assert "MD5" in text

    md = render_diff_markdown(diff)
    assert "| Resolved | 1 |" in md

    parsed = json.loads(render_diff_json(diff))
    assert parsed["has_regressions"] is True


def test_cli_diff_burn_down_and_fail_on_regression():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        base_file = root / "base.json"
        good_file = root / "good.json"
        bad_file = root / "bad.json"

        base_file.write_text(
            json.dumps(_make_report([("P0", "config", "nginx.conf", "SHA-1")])),
            encoding="utf-8",
        )
        good_file.write_text(
            json.dumps(_make_report([("OK", "config", "nginx.conf", "Hybrid X25519MLKEM768")])),
            encoding="utf-8",
        )
        bad_file.write_text(
            json.dumps(_make_report([
                ("P0", "config", "nginx.conf", "SHA-1"),
                ("P0", "config", "sshd_config", "3DES"),
            ])),
            encoding="utf-8",
        )

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code_ok = main(["diff", str(base_file), str(good_file), "--fail-on-regression"])
        assert code_ok == 0
        assert "Resolved: 1" in buf.getvalue()

        buf2 = io.StringIO()
        with contextlib.redirect_stdout(buf2):
            code_fail = main(["diff", str(base_file), str(bad_file), "--fail-on-regression", "--format", "json"])
        assert code_fail == 2
        assert json.loads(buf2.getvalue())["counts"]["added"] == 1
