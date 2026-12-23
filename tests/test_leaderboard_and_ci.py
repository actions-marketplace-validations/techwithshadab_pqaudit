"""The published leaderboard changes only when a verdict does, and CI runs pinned code."""

from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import re
import subprocess
import sys

import pytest

import pqaudit

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(scope="module")
def board():
    spec = importlib.util.spec_from_file_location("_leaderboard_ci", ROOT / "scripts" / "update_leaderboard.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules["_leaderboard_ci"] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def payload():
    return json.loads((ROOT / "docs" / "leaderboard" / "data.json").read_text(encoding="utf-8"))


def _probe(**overrides) -> pqaudit.TLSProbeResult:
    values = dict.fromkeys(
        ("cert_subject", "cert_not_after", "cert_key_algorithm", "cert_key_bits", "cert_sig_hash")
    )
    values |= {"host": "h.example", "port": 443, "protocol": "TLSv1.3", "cipher_name": "TLS_AES_256_GCM_SHA384",
               "cipher_bits": 256} | overrides  # fmt: skip
    return pqaudit.TLSProbeResult(**values)


ENTRY = {"host": "h.example", "org": "Example", "sector": "Test"}


def test_a_host_that_prefers_classical_is_neither_ready_nor_classical_only(board, monkeypatch):
    probe = _probe(
        negotiated_group="X25519", hybrid_pqc_supported=True, pq_status="supported_not_preferred",
        pq_group_supported="X25519MLKEM768",
    )  # fmt: skip
    monkeypatch.setattr(board.pqaudit, "probe_tls_endpoint", lambda *_a, **_k: probe)
    row = board._probe_tls_entry(ENTRY, 1.0)
    assert row["hybrid_pqc"] is False
    assert board._tls_status(row) == "Supports hybrid, prefers classical"


def test_rows_measured_before_pq_status_do_not_claim_missing_support(board):
    assert board._tls_status({"hybrid_pqc": False, "key_exchange_group": "X25519"}) == "Classical negotiated"
    assert board._tls_status({"hybrid_pqc": False, "pq_status": "unknown"}) == "Classical negotiated"
    assert board._tls_status({"hybrid_pqc": False, "pq_status": "not_found"}) == "No hybrid support found"


def test_one_failed_probe_is_tried_again(board, monkeypatch):
    answers = [_probe(error="timed out", pq_status="unknown"),
               _probe(negotiated_group="X25519MLKEM768", pq_status="negotiated")]  # fmt: skip
    monkeypatch.setattr(board.pqaudit, "probe_tls_endpoint", lambda *_a, **_k: answers.pop(0))
    assert board._probe_tls_entry(ENTRY, 1.0)["hybrid_pqc"] is True


@pytest.mark.parametrize(
    ("banner", "software"),
    [("SSH-2.0-conker_d277e519ec-17820 41f935d90013", "conker"), ("SSH-2.0-f2a366d0", ""),
     ("SSH-2.0-OpenSSH_10.6p2 Debian-1~bpo13+1", "OpenSSH_10.6p2"), ("SSH-2.0-GitLab-SSHD", "GitLab-SSHD"),
     ("SSH-2.0-SSHBlackbox.10", "SSHBlackbox.10"), ("", "")],
)  # fmt: skip
def test_banners_are_reduced_to_the_software(board, banner, software):
    assert board._server_software(banner) == software


def test_committed_data_carries_nothing_that_changes_on_every_run(payload):
    text = json.dumps(payload)
    for volatile in ("scan_seconds", "server_banner", "kex_count"):
        assert volatile not in text


def test_only_a_verdict_or_score_counts_as_a_change(board, payload):
    again = copy.deepcopy(payload)
    again["updated_utc"] = "2099-01-01 00:00 UTC"
    again["oss_repos"][0]["counts"]["P1"] += 3
    again["ssh_hosts"][0]["server_software"] = "something-else"
    assert board.verdicts(again) == board.verdicts(payload)
    assert board.describe_changes(payload, again) == []

    again["tls_domains"][0]["key_exchange_group"] = "X25519"
    again["oss_repos"][0]["readiness_score"] = 1
    assert board.verdicts(again) != board.verdicts(payload)
    changes = board.describe_changes(payload, again)
    assert len(changes) == 2
    assert "key_exchange_group X25519MLKEM768 -> X25519" in changes[0]


def test_an_unchanged_run_writes_nothing(board, payload, monkeypatch, tmp_path):
    out = tmp_path / "leaderboard"
    out.mkdir()
    payload["pqaudit_version"] = pqaudit.__version__
    (out / "data.json").write_text(json.dumps(payload), encoding="utf-8")
    before = (out / "data.json").read_bytes()
    monkeypatch.setattr(board, "OUT_DIR", out)
    rows = {r["host"]: r for r in payload["tls_domains"] + payload["ssh_hosts"]}
    monkeypatch.setattr(board, "_probe_tls_entry", lambda e, _t: dict(rows[e["host"]]))
    monkeypatch.setattr(board, "_probe_ssh_entry", lambda e, _t: dict(rows[e["host"]]))
    monkeypatch.setattr(sys, "argv", ["update_leaderboard.py", "--probe-live"])
    board.main()
    assert (out / "data.json").read_bytes() == before
    assert not (out / "index.md").exists()


def test_scores_come_with_a_warning_about_what_is_missed():
    for page in ("docs/leaderboard/index.md", "docs/reports/oss-benchmark-2026.md", "README.md"):
        text = (ROOT / page).read_text(encoding="utf-8").lower()
        assert "provisional" in text or "a score describes what a scan found" in text, page
    # The leaderboard is written by a scheduled run, so its next version is checked at the source.
    assert "guides/accuracy.md" in (ROOT / "scripts/update_leaderboard.py").read_text(encoding="utf-8")


def test_the_published_accuracy_matches_the_judgements():
    script = [sys.executable, str(ROOT / "scripts/update_accuracy_tables.py"), "--check"]
    result = subprocess.run(script, capture_output=True, text=True)
    assert result.returncode == 0, result.stdout


def test_every_action_is_pinned_to_a_commit():
    # A tag can be moved to other code after review; a commit hash cannot. The
    # version comment is what Dependabot reads to keep the hash current.
    files = [*sorted((ROOT / ".github" / "workflows").glob("*.yml")), ROOT / "action.yml"]
    uses = [(f.name, line.strip()) for f in files for line in f.read_text(encoding="utf-8").splitlines() if "uses:" in line]
    assert len(uses) > 15
    for name, line in uses:
        assert re.search(r"uses: [\w./-]+@[0-9a-f]{40} # v\d+\.\d+\.\d+$", line), f"{name}: {line}"


def test_the_refresh_can_update_an_open_pull_request():
    """Without the branch at hand, `--force-with-lease` refuses every push after the first."""
    workflow = (ROOT / ".github" / "workflows" / "leaderboard.yml").read_text(encoding="utf-8")
    fetch = 'git fetch --depth=1 origin "+refs/heads/$BRANCH:refs/remotes/origin/$BRANCH"'
    assert workflow.index(fetch) < workflow.index("git push --force-with-lease")


def test_the_page_says_about_pqaudit_what_was_measured(board, payload):
    page = (ROOT / "docs" / "leaderboard" / "index.md").read_text(encoding="utf-8")
    (row,) = [r for r in payload["oss_repos"] if r["repo"] == board.SELF]
    assert f"gives itself {row['readiness_score']}/100" in page or row["readiness_score"] is None
    assert board._about_itself(row) in page
    assert "reports `N/A`" in board._about_itself({**row, "readiness_score": None})
    assert f"**{len(payload['oss_repos']) - 1}** projects audited" in page
