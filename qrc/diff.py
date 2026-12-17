"""Baseline snapshot diffing to track post-quantum remediation burn-down."""

from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
from typing import Any

from . import DIFF_SCHEMA_VERSION
from .risk import Priority


@dataclass(frozen=True)
class DiffChange:
    location: str
    source: str
    primitive: str
    before_priority: str | None
    after_priority: str | None
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "location": self.location,
            "source": self.source,
            "primitive": self.primitive,
            "before_priority": self.before_priority,
            "after_priority": self.after_priority,
            "detail": self.detail,
        }


@dataclass(frozen=True)
class DiffResult:
    resolved: tuple[DiffChange, ...]
    added: tuple[DiffChange, ...]
    improved: tuple[DiffChange, ...]
    regressed: tuple[DiffChange, ...]
    unchanged_count: int
    baseline_summary: dict[str, int]
    current_summary: dict[str, int]

    @property
    def has_regressions(self) -> bool:
        return bool(self.added or self.regressed)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": DIFF_SCHEMA_VERSION,
            "has_regressions": self.has_regressions,
            "counts": {
                "resolved": len(self.resolved),
                "added": len(self.added),
                "improved": len(self.improved),
                "regressed": len(self.regressed),
                "unchanged": self.unchanged_count,
            },
            "baseline_summary": self.baseline_summary,
            "current_summary": self.current_summary,
            "resolved": [c.to_dict() for c in self.resolved],
            "added": [c.to_dict() for c in self.added],
            "improved": [c.to_dict() for c in self.improved],
            "regressed": [c.to_dict() for c in self.regressed],
        }


def _index_plan(report_data: dict[str, Any]) -> dict[tuple[str, str, str], dict[str, Any]]:
    indexed: dict[tuple[str, str, str], dict[str, Any]] = {}
    for entry in report_data.get("remediation_plan", []):
        disc = entry.get("discovery", {})
        finding = disc.get("finding", {})
        source = str(disc.get("source", "unknown"))
        location = str(disc.get("location", "unknown"))
        primitive = str(finding.get("primitive", disc.get("primitive", "unknown")))
        indexed[(source, location, primitive)] = entry
    return indexed


def _priority_rank(code: str | None) -> int:
    if not code:
        return 99
    try:
        return Priority[code.upper()].rank
    except KeyError:
        return 99


def diff_reports(baseline: dict[str, Any], current: dict[str, Any]) -> DiffResult:
    """Compare a baseline JSON audit report against a current JSON audit report."""
    base_idx = _index_plan(baseline)
    curr_idx = _index_plan(current)

    resolved: list[DiffChange] = []
    added: list[DiffChange] = []
    improved: list[DiffChange] = []
    regressed: list[DiffChange] = []
    unchanged = 0

    all_keys = sorted(set(base_idx) | set(curr_idx))
    for key in all_keys:
        source, location, primitive = key
        b_entry = base_idx.get(key)
        c_entry = curr_idx.get(key)

        b_prio = b_entry.get("priority") if b_entry else None
        c_prio = c_entry.get("priority") if c_entry else None
        b_actionable = b_prio is not None and b_prio != Priority.OK.value
        c_actionable = c_prio is not None and c_prio != Priority.OK.value

        detail = ""
        if c_entry:
            detail = str(c_entry.get("discovery", {}).get("detail", ""))
        elif b_entry:
            detail = str(b_entry.get("discovery", {}).get("detail", ""))

        if b_actionable and not c_actionable:
            resolved.append(DiffChange(location, source, primitive, b_prio, c_prio or "REMOVED", detail))
        elif not b_actionable and c_actionable:
            added.append(DiffChange(location, source, primitive, b_prio or "NONE", c_prio, detail))
        elif b_actionable and c_actionable:
            b_rank = _priority_rank(b_prio)
            c_rank = _priority_rank(c_prio)
            if c_rank > b_rank:
                improved.append(DiffChange(location, source, primitive, b_prio, c_prio, detail))
            elif c_rank < b_rank:
                regressed.append(DiffChange(location, source, primitive, b_prio, c_prio, detail))
            else:
                unchanged += 1

    return DiffResult(
        resolved=tuple(resolved),
        added=tuple(added),
        improved=tuple(improved),
        regressed=tuple(regressed),
        unchanged_count=unchanged,
        baseline_summary=dict(baseline.get("summary", {})),
        current_summary=dict(current.get("summary", {})),
    )


def diff_report_files(baseline_path: str | Path, current_path: str | Path) -> DiffResult:
    """Load two JSON audit report files and compute their DiffResult."""
    base_data = json.loads(Path(baseline_path).read_text(encoding="utf-8"))
    curr_data = json.loads(Path(current_path).read_text(encoding="utf-8"))
    return diff_reports(base_data, curr_data)


def render_diff_json(result: DiffResult) -> str:
    return json.dumps(result.to_dict(), indent=2)


def render_diff_text(result: DiffResult) -> str:
    lines = [
        "Quantum Ready Commons — Remediation Burn-Down Diff",
        "=" * 50,
        (
            f"Resolved: {len(result.resolved)}  |  Improved: {len(result.improved)}  |  "
            f"Added: {len(result.added)}  |  Regressed: {len(result.regressed)}  |  "
            f"Unchanged: {result.unchanged_count}"
        ),
        "",
    ]

    if result.resolved:
        lines.append("Resolved findings:")
        for c in result.resolved:
            lines.append(f"  - [{c.before_priority} -> {c.after_priority}] {c.primitive} at {c.location}")

    if result.improved:
        lines.append("Improved priority:")
        for c in result.improved:
            lines.append(f"  - [{c.before_priority} -> {c.after_priority}] {c.primitive} at {c.location}")

    if result.added:
        lines.append("New findings (regression):")
        for c in result.added:
            lines.append(f"  + [{c.after_priority}] {c.primitive} at {c.location} — {c.detail}")

    if result.regressed:
        lines.append("Worsened priority (regression):")
        for c in result.regressed:
            lines.append(f"  ! [{c.before_priority} -> {c.after_priority}] {c.primitive} at {c.location}")

    if not (result.resolved or result.improved or result.added or result.regressed):
        lines.append("No changes in actionable findings between baseline and current snapshot.")

    return "\n".join(lines)


def render_diff_markdown(result: DiffResult) -> str:
    lines = [
        "# Quantum Ready Commons — Remediation Burn-Down Diff",
        "",
        "| Metric | Count |",
        "|---|---:|",
        f"| Resolved | {len(result.resolved)} |",
        f"| Improved | {len(result.improved)} |",
        f"| Added (Regression) | {len(result.added)} |",
        f"| Worsened (Regression) | {len(result.regressed)} |",
        f"| Unchanged | {result.unchanged_count} |",
        "",
    ]
    if result.resolved:
        lines.append("## Resolved")
        for c in result.resolved:
            lines.append(f"- **{c.primitive}** at `{c.location}` (`{c.before_priority}` -> `{c.after_priority}`)")
        lines.append("")
    if result.added:
        lines.append("## New Findings")
        for c in result.added:
            lines.append(f"- **{c.after_priority}** `{c.primitive}` at `{c.location}`: {c.detail}")
        lines.append("")
    if result.regressed:
        lines.append("## Worsened Priority")
        for c in result.regressed:
            lines.append(f"- **{c.primitive}** at `{c.location}` (`{c.before_priority}` -> `{c.after_priority}`)")
        lines.append("")
    return "\n".join(lines).rstrip()
