#!/usr/bin/env python3
"""Compare what pqaudit reports with what the labelled samples say it should report.

    python scripts/measure_detection.py            # table per language
    python scripts/measure_detection.py --verbose  # and every line that differs

A line that uses cryptography ends in a comment such as `expect: sha-1, aes-256`. A line
marked `miss:` is a use pqaudit is known not to find; it counts against recall. Everything
else in a sample must stay unreported.

The samples were written together with the rules, so this shows that detection has not
got worse. It does not show how good detection is on code nobody has labelled; for that see
docs/guides/accuracy.md.
"""

from __future__ import annotations

import argparse
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from pqaudit.classify import classify  # noqa: E402
from pqaudit.codescan import scan_source_text  # noqa: E402
from pqaudit.filescan import scan_path  # noqa: E402

SAMPLES = ROOT / "tests" / "detection"
PROJECTS = ROOT / "tests" / "projects"  # each folder is a small project, scanned as a whole
_LABEL_RE = re.compile(r"\b(expect|miss):\s*([a-z0-9+/, -]+?)\s*(?:\*/|$)")
_LANGUAGES = {
    ".py": "Python", ".java": "Java", ".kt": "Kotlin", ".go": "Go", ".c": "C/C++", ".cpp": "C/C++", ".js": "JavaScript/TypeScript",
    ".ts": "JavaScript/TypeScript", ".rs": "Rust", ".cs": "C#", ".php": "PHP", ".rb": "Ruby", ".swift": "Swift",
    ".sol": "Solidity",
}  # fmt: skip

Use = tuple[str, int, str]  # file, line, primitive


@dataclass
class Score:
    """How the findings for one language compare with the labels."""

    found: set[Use] = field(default_factory=set)
    missed: set[Use] = field(default_factory=set)
    known_misses: set[Use] = field(default_factory=set)
    false: set[Use] = field(default_factory=set)

    @property
    def recall(self) -> float:
        real = len(self.found) + len(self.missed) + len(self.known_misses)
        return len(self.found) / real if real else 1.0

    @property
    def precision(self) -> float:
        reported = len(self.found) + len(self.false)
        return len(self.found) / reported if reported else 1.0


def measure_project(folder: Path) -> Score:
    """Scan a whole folder, so that names lead from one file to another."""
    score = Score()
    expected: set[Use] = set()
    for path in folder.rglob("*"):
        if path.is_file():
            name = path.relative_to(folder).as_posix()
            expected |= {(name, line, primitive) for _, line, primitive in labels(path)[0]}
    reported = set()
    for item in scan_path(folder):
        name, _, line = item.location.rpartition(":")
        reported.add((name, int(line), item.finding.primitive))
    score.found, score.missed, score.false = reported & expected, expected - reported, reported - expected
    return score


def labels(path: Path) -> tuple[set[Use], set[Use]]:
    """The uses a sample says must be found, and the ones known to be missed."""
    expected: set[Use] = set()
    known: set[Use] = set()
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        label = _LABEL_RE.search(line)
        if label:
            uses = {(path.name, number, classify(p.strip()).primitive) for p in label[2].split(",")}
            (expected if label[1] == "expect" else known).update(uses)
    return expected, known


def measure(paths: Iterable[Path] | None = None) -> dict[str, Score]:
    scores: dict[str, Score] = {}
    for path in sorted(paths or SAMPLES.iterdir()):
        language = _LANGUAGES.get(path.suffix)
        if language is None:
            continue
        expected, known = labels(path)
        reported = {
            (path.name, int(item.location.rsplit(":", 1)[1]), item.finding.primitive)
            for item in scan_source_text(path, path.read_text(encoding="utf-8"), path.name)
        }
        score = scores.setdefault(language, Score())
        score.found |= reported & (expected | known)
        score.missed |= expected - reported
        score.known_misses |= known - reported
        score.false |= reported - expected - known
    return scores


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--verbose", action="store_true", help="list every line that differs")
    options = parser.parse_args()

    scores = measure()
    for folder in sorted(PROJECTS.iterdir()):
        scores[f"Project: {folder.name}"] = measure_project(folder)
    print(f"{'Language':24}{'Labelled':>9}{'Found':>7}{'False':>7}{'Recall':>9}{'Precision':>11}")
    for language, score in sorted(scores.items()):
        labelled = len(score.found) + len(score.missed) + len(score.known_misses)
        print(
            f"{language:24}{labelled:>9}{len(score.found):>7}{len(score.false):>7}"
            f"{score.recall:>9.1%}{score.precision:>11.1%}"
        )
        if options.verbose:
            for what, uses in (("missed", score.missed | score.known_misses), ("false", score.false)):
                for name, line, primitive in sorted(uses):
                    print(f"    {what}: {name}:{line} {primitive}")
    return 1 if any(s.missed or s.false for s in scores.values()) else 0


if __name__ == "__main__":
    raise SystemExit(main())
