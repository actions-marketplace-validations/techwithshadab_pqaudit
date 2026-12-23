#!/usr/bin/env python3
"""Write the measured accuracy into the README and the accuracy page, from the published judgements.

    python scripts/update_accuracy_tables.py          # rewrite both tables
    python scripts/update_accuracy_tables.py --check  # exit 1 if one is out of date
"""

from __future__ import annotations

import json
from pathlib import Path
import re
import sys
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
SOURCE = ROOT / "docs" / "reports" / "accuracy-2026-12.json"
MARKED = re.compile(r"(<!-- accuracy-table -->\n).*?(<!-- /accuracy-table -->)", re.DOTALL)


def _share(entry: dict[str, Any], name: str) -> str:
    value = f"**{entry[name]:.0%}**"
    low, high = entry[f"{name}_low"], entry.get(f"{name}_high", 1.0)
    everything = entry["findings_judged"] == entry["findings"] if name == "precision" else low == high
    if everything:
        return value
    return f"{value} (at least {low:.0%})" if high == 1.0 else f"{value} ({low:.0%} to {high:.0%})"


def _label(entry: dict[str, Any]) -> str:
    if entry["language"] != "C#":
        return entry["language"]
    return "C#, first measurement" if entry["measured_with"] == "first look" else "C#, after the fix"


def tables() -> dict[Path, str]:
    entries = json.loads(SOURCE.read_text(encoding="utf-8"))["languages"]
    full = ["| Language | Findings that are right | Uses that are found | Judged | Projects |", "|---|---|---|---|---|"]
    short = ["| Language | Findings that are right | Uses that are found |", "|---|---|---|"]
    for entry in entries:
        shares = f"| {_label(entry)} | {_share(entry, 'precision')} | {_share(entry, 'recall')} |"
        projects = ", ".join(
            f"[{p['url'].rsplit('/', 1)[1]}]({p['url']}/tree/{p['commit']})" for p in entry["projects"]
        )
        judged = f"{entry['findings_judged']} of {entry['findings']} findings, {entry['lines_judged']} of {entry['lines']} lines"
        full.append(f"{shares} {judged} | {projects} |")
        short.append(shares)
    return {
        ROOT / "docs" / "guides" / "accuracy.md": "\n".join(full) + "\n",
        ROOT / "README.md": "\n".join(short) + "\n",
    }


def main() -> int:
    stale = []
    for path, table in tables().items():
        text = path.read_text(encoding="utf-8")
        wanted = MARKED.sub(lambda m: m[1] + table + m[2], text)
        if wanted != text:
            stale.append(path.name)
            if "--check" not in sys.argv:
                path.write_text(wanted, encoding="utf-8")
    if stale:
        print(("out of date: " if "--check" in sys.argv else "updated: ") + ", ".join(stale))
    return 1 if stale and "--check" in sys.argv else 0


if __name__ == "__main__":
    sys.exit(main())
