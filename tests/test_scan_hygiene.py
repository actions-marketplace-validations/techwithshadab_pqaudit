"""Scanner hygiene: what gets walked, and what coverage actually means."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from pqaudit.filescan import _SKIP_DIRS
from pqaudit.risk import _compute_coverage, build_remediation_plan
from pqaudit.filescan import scan_path


class TestGeneratedOutputIsNotSource:
    """A docs build embeds the insecure examples a security project documents.

    Scanning `site/` made pqaudit report its own teaching material as findings:
    the repo scored 58/100 (D) with a P0 from `site/search/search_index.json`,
    against 90/100 (A) for the same tree without build output.
    """

    @pytest.mark.parametrize(
        "directory",
        ["site", "_site", "_build", ".docusaurus", ".next", "htmlcov", "storybook-static"],
    )
    def test_generated_directories_are_skipped(self, directory: str) -> None:
        assert directory in _SKIP_DIRS

    @pytest.mark.parametrize("directory", ["src", "lib", "config", "deploy", "infra"])
    def test_real_source_directories_are_not_skipped(self, directory: str) -> None:
        assert directory not in _SKIP_DIRS

    def test_a_docs_search_index_produces_no_findings(self, tmp_path: Path) -> None:
        """mkdocs' search index is prose about config, not config."""
        site = tmp_path / "site" / "search"
        site.mkdir(parents=True)
        (site / "search_index.json").write_text(
            json.dumps(
                {
                    "config": {"lang": ["en"]},
                    "docs": [
                        {
                            "location": "guide/",
                            "title": "Guide",
                            "text": "Never disable encryption at rest (encrypted = false) "
                            "and never set verify: false in production.",
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        (tmp_path / "app.py").write_text("import hashlib\nh = hashlib.sha256()\n", encoding="utf-8")

        items = scan_path(str(tmp_path))
        from_site = [i for i in items if "site/" in i.location]
        assert not from_site, f"build output was scanned: {[i.location for i in from_site]}"


class TestCoverageCountsWhatWasInspected:
    """Coverage counted planes that produced findings, so clean code read as unaudited."""

    def test_a_scanned_path_marks_filesystem_planes_inspected(self) -> None:
        clean = _compute_coverage((), paths_scanned=1)
        assert "code" in clean.inspected_planes
        assert "dependencies" in clean.inspected_planes
        assert "code" not in clean.missing_planes

    def test_live_transport_still_requires_a_probe(self) -> None:
        clean = _compute_coverage((), paths_scanned=1)
        assert "live_transport" in clean.missing_planes
        assert clean.score_pct == 80, "four of five core planes"

    def test_probing_completes_coverage(self) -> None:
        full = _compute_coverage((), paths_scanned=1, tls_probe_count=1)
        assert "live_transport" in full.inspected_planes
        assert full.score_pct == 100
        assert full.missing_planes == ()

    def test_scanning_nothing_is_still_unverified(self) -> None:
        nothing = _compute_coverage((), paths_scanned=0)
        assert nothing.score_pct == 0
        assert nothing.verified is False

    def test_percentage_never_contradicts_the_plane_list(self) -> None:
        """"100% ... not verified: live_transport" was reachable before."""
        for probes in (0, 1):
            cov = _compute_coverage((), paths_scanned=1, tls_probe_count=probes)
            if cov.score_pct == 100:
                assert cov.missing_planes == ()
            if cov.missing_planes:
                assert cov.score_pct < 100


class TestFlagNamesSayWhichHalfTheyAffect:
    """--include-tests and --include-test-paths differed by one word and one meaning."""

    @pytest.mark.parametrize(
        "flag,attr",
        [
            ("--scan-tests", "include_tests"),
            ("--include-tests", "include_tests"),
            ("--score-tests", "include_test_paths"),
            ("--include-test-paths", "include_test_paths"),
        ],
    )
    def test_both_spellings_are_accepted(self, flag: str, attr: str, tmp_path: Path) -> None:
        from pqaudit.cli import main

        assert main(["audit", flag, "--no-env", "--path", str(tmp_path)]) in (0, 2)
