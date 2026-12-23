"""Baseline snapshot diffing to track post-quantum remediation burn-down."""

from __future__ import annotations

from dataclasses import dataclass
from functools import cached_property
import json
from pathlib import Path
from typing import Any

from . import DIFF_SCHEMA_VERSION
from .inventory import split_location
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
    baseline_readiness_score: int | None = None
    current_readiness_score: int | None = None
    baseline_agility_score: int | None = None
    current_agility_score: int | None = None
    baseline_maturity: str | None = None
    current_maturity: str | None = None

    def summary_line(self) -> str:
        return (
            f"{len(self.added)} new, {len(self.regressed)} worse, {len(self.improved)} better, "
            f"{len(self.resolved)} resolved, {self.unchanged_count} unchanged"
        )

    def is_new(self, source: str, location: str, primitive: str) -> bool:
        """Whether this finding was not in the baseline."""
        return (source, location, primitive) in self._added_keys

    @cached_property
    def _added_keys(self) -> frozenset[tuple[str, str, str]]:
        return frozenset((c.source, c.location, c.primitive) for c in self.added)

    @property
    def has_regressions(self) -> bool:
        return bool(self.added or self.regressed)

    @property
    def readiness_delta(self) -> int | None:
        if self.baseline_readiness_score is None or self.current_readiness_score is None:
            return None
        return self.current_readiness_score - self.baseline_readiness_score

    @property
    def agility_delta(self) -> int | None:
        if self.baseline_agility_score is None or self.current_agility_score is None:
            return None
        return self.current_agility_score - self.baseline_agility_score

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "schema_version": DIFF_SCHEMA_VERSION,
            "has_regressions": self.has_regressions,
            "counts": {
                "resolved": len(self.resolved),
                "added": len(self.added),
                "improved": len(self.improved),
                "regressed": len(self.regressed),
                "unchanged": self.unchanged_count,
            },
            "score_deltas": {
                "baseline_readiness": self.baseline_readiness_score,
                "current_readiness": self.current_readiness_score,
                "readiness_delta": self.readiness_delta,
                "baseline_agility": self.baseline_agility_score,
                "current_agility": self.current_agility_score,
                "agility_delta": self.agility_delta,
                "baseline_maturity": self.baseline_maturity,
                "current_maturity": self.current_maturity,
            },
            "baseline_summary": self.baseline_summary,
            "current_summary": self.current_summary,
            "resolved": [c.to_dict() for c in self.resolved],
            "added": [c.to_dict() for c in self.added],
            "improved": [c.to_dict() for c in self.improved],
            "regressed": [c.to_dict() for c in self.regressed],
        }
        return payload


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


_Key = tuple[str, str, str]

# Above this many pairs in one file, uses are matched in order instead of by distance.
_MAX_PAIRS = 40_000


def _moved(baseline: set[_Key], current: set[_Key]) -> dict[_Key, _Key]:
    """Match uses that only changed line, because something above them was added or removed.

    Within one file, uses of the same primitive are matched to the nearest line, each once.
    A file with more uses than before therefore has exactly that many new ones.
    """
    groups: dict[_Key, tuple[list[tuple[int, _Key]], list[tuple[int, _Key]]]] = {}
    for side, keys in enumerate((baseline - current, current - baseline)):
        for key in keys:
            source, location, primitive = key
            path, line = split_location(location, source)
            if line is not None:
                groups.setdefault((source, path, primitive), ([], []))[side].append((line, key))
    moved: dict[_Key, _Key] = {}
    for before, after in groups.values():
        before.sort()
        after.sort()
        if len(before) * len(after) > _MAX_PAIRS:
            moved.update((new[1], old[1]) for old, new in zip(before, after))
            continue
        used: set[_Key] = set()
        for _, old, new in sorted((abs(o[0] - n[0]), o[1], n[1]) for o in before for n in after):
            if old not in used and new not in moved:
                used.add(old)
                moved[new] = old
    return moved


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

    moved = _moved(set(base_idx), set(curr_idx))
    all_keys = sorted((set(base_idx) - set(moved.values())) | set(curr_idx))
    for key in all_keys:
        source, location, primitive = key
        b_entry = base_idx.get(moved.get(key, key))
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

    b_readiness = (baseline.get("readiness") or {}).get("score")
    c_readiness = (current.get("readiness") or {}).get("score")
    b_agility = (baseline.get("crypto_agility") or {}).get("score")
    c_agility = (current.get("crypto_agility") or {}).get("score")
    b_maturity = (baseline.get("maturity") or {}).get("level")
    c_maturity = (current.get("maturity") or {}).get("level")

    return DiffResult(
        resolved=tuple(resolved),
        added=tuple(added),
        improved=tuple(improved),
        regressed=tuple(regressed),
        unchanged_count=unchanged,
        baseline_summary=dict(baseline.get("summary", {})),
        current_summary=dict(current.get("summary", {})),
        baseline_readiness_score=int(b_readiness) if isinstance(b_readiness, int) else None,
        current_readiness_score=int(c_readiness) if isinstance(c_readiness, int) else None,
        baseline_agility_score=int(b_agility) if isinstance(b_agility, int) else None,
        current_agility_score=int(c_agility) if isinstance(c_agility, int) else None,
        baseline_maturity=str(b_maturity) if b_maturity else None,
        current_maturity=str(c_maturity) if c_maturity else None,
    )


def load_report(path: str | Path) -> dict[str, Any]:
    """Read a report written with `--format json`, and say so plainly if a file is something else."""
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise ValueError(f"{path} is not JSON: {exc}") from exc
    plan = data.get("remediation_plan") if isinstance(data, dict) else None
    if not isinstance(plan, list) or not all(
        isinstance(entry, dict) and isinstance(entry.get("discovery"), dict) for entry in plan
    ):
        raise ValueError(f"{path} is not a pqaudit JSON report (write one with --format json)")
    return data


def diff_report_files(baseline_path: str | Path, current_path: str | Path) -> DiffResult:
    """Load two JSON audit report files and compute their DiffResult."""
    return diff_reports(load_report(baseline_path), load_report(current_path))


def render_diff_json(result: DiffResult) -> str:
    return json.dumps(result.to_dict(), indent=2)


def render_diff_text(result: DiffResult) -> str:
    lines = [
        "pqaudit: Remediation Burn-Down Diff",
        "=" * 58,
        (
            f"Resolved: {len(result.resolved)}  |  Improved: {len(result.improved)}  |  "
            f"Added: {len(result.added)}  |  Regressed: {len(result.regressed)}  |  "
            f"Unchanged: {result.unchanged_count}"
        ),
    ]
    delta_parts: list[str] = []
    if result.readiness_delta is not None:
        delta_parts.append(
            f"Readiness: {result.baseline_readiness_score} -> {result.current_readiness_score} ({result.readiness_delta:+d})"
        )
    if result.agility_delta is not None:
        delta_parts.append(
            f"Agility: {result.baseline_agility_score} -> {result.current_agility_score} ({result.agility_delta:+d})"
        )
    if result.baseline_maturity and result.current_maturity:
        delta_parts.append(f"Maturity: {result.baseline_maturity} -> {result.current_maturity}")
    if delta_parts:
        lines.append(" | ".join(delta_parts))
    lines.append("")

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
            lines.append(f"  + [{c.after_priority}] {c.primitive} at {c.location}: {c.detail}")

    if result.regressed:
        lines.append("Worsened priority (regression):")
        for c in result.regressed:
            lines.append(f"  ! [{c.before_priority} -> {c.after_priority}] {c.primitive} at {c.location}")

    if not (result.resolved or result.improved or result.added or result.regressed):
        lines.append("No changes in actionable findings between baseline and current snapshot.")

    return "\n".join(lines)


def render_diff_markdown(result: DiffResult) -> str:
    lines = [
        "# pqaudit: Remediation Burn-Down Diff",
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
    if result.readiness_delta is not None or result.agility_delta is not None or result.current_maturity:
        if result.readiness_delta is not None:
            lines.append(
                f"- **Readiness Score:** `{result.baseline_readiness_score}` -> `{result.current_readiness_score}` (`{result.readiness_delta:+d}`)"
            )
        if result.agility_delta is not None:
            lines.append(
                f"- **Crypto-Agility:** `{result.baseline_agility_score}` -> `{result.current_agility_score}` (`{result.agility_delta:+d}`)"
            )
        if result.baseline_maturity and result.current_maturity:
            lines.append(f"- **PQC Maturity:** `{result.baseline_maturity}` -> `{result.current_maturity}`")
        lines.append("")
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
