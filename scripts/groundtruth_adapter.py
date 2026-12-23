"""Adapter for pqaudit, for github.com/staraysiv/groundtruth-pqc.

Copy this file to `harness/adapters/pqaudit.py` in that repository and add it to the list in
`harness/run.py`. Setup (one-off), into vendor/ (gitignored):

    python3 -m pip download --no-deps --no-binary :none: pqaudit==1.1.0 -d vendor/pqaudit
    unzip -q vendor/pqaudit/pqaudit-*.whl -d vendor/pqaudit/whl

Standard library only, so it runs from the unpacked files with no install, and it opens no
connection. Findings come from the CycloneDX 1.6 CBOM's evidence.occurrences.

This has not been run against the benchmark's answer key: a scanner should not be
tuned to the test it is measured by. The score belongs to whoever maintains the benchmark.
"""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
SRC = Path(os.environ.get("PQAUDIT_SRC", ROOT / "vendor" / "pqaudit" / "whl"))

NAME = "pqaudit"
LANGS = ("python", "java", "go", "c")
LAST_CBOM = None
_CLI = "import sys; sys.path.insert(0, sys.argv.pop(1)); from pqaudit.cli import main; sys.exit(main())"


def _run(*args, cwd=None):
    return subprocess.run([sys.executable, "-I", "-c", _CLI, str(SRC), *args], cwd=cwd, capture_output=True, text=True)


VERSION = _run("--version").stdout.split()[-1] if (SRC / "pqaudit").is_dir() else "not installed"


def scan(corpus_root, lang):
    global LAST_CBOM
    with tempfile.TemporaryDirectory() as out:
        cbom = Path(out) / "cbom.json"
        # --include-tests: a benchmark's programs are what is being asked about, whatever they are called.
        result = _run(
            "audit", "--no-env", "--include-tests", "--path", ".", "--format", "cbom", "--output", str(cbom),
            cwd=corpus_root,
        )  # fmt: skip
        if not cbom.exists():
            raise RuntimeError(f"pqaudit failed ({result.returncode}): {result.stdout[-500:]}{result.stderr[-500:]}")
        LAST_CBOM = json.loads(cbom.read_text(encoding="utf-8"))
    return [
        {"file": os.path.normpath(place["location"]), "line": place["line"], "family": c["name"], "raw_rule": c["name"]}
        for c in LAST_CBOM["components"]
        for place in c["evidence"]["occurrences"]
        if "line" in place
    ]
