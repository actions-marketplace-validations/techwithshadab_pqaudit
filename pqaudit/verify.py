"""Check that a fix worked: scan the changed file again, or ask the server again.

A file counts as fixed when no finding is left that needs work soon (P0 or P1). With an earlier
report it counts as fixed when the findings that report has for it are gone. A server counts as
fixed when it agrees on an ML-KEM key exchange and nothing it uses is broken today. When a check
could not be made, the answer is that, and never "fixed".
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass
from functools import partial
from pathlib import Path, PurePosixPath
from typing import Any

from .classify import classify
from .filescan import scan_file_in_project, scan_path, why_not_read
from .hybridgap import HybridGap
from .inventory import DiscoveryItem, split_location
from .risk import Priority, RemediationItem, build_remediation_plan
from .ssh import discover_ssh_endpoint, parse_ssh_target
from .tls import discover_tls_endpoint, parse_endpoint_target

FIXED = "fixed"
NOT_FIXED = "not_fixed"
NOT_CHECKED = "not_checked"


@dataclass(frozen=True)
class Finding:
    """One finding, as short as an answer needs it."""

    priority: str
    primitive: str
    location: str
    detail: str

    def to_dict(self) -> dict[str, str]:
        return {
            "priority": self.priority,
            "primitive": self.primitive,
            "location": self.location,
            "detail": self.detail,
        }


@dataclass(frozen=True)
class FixCheck:
    """Whether a fix worked, and what is still open."""

    target: str
    kind: str  # "file", "tls" or "ssh"
    status: str
    summary: str
    open: tuple[Finding, ...] = ()
    gone: tuple[Finding, ...] = ()
    hybrid_gap: HybridGap | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "kind": self.kind,
            "status": self.status,
            "summary": self.summary,
            "open": [f.to_dict() for f in self.open],
            "gone": [f.to_dict() for f in self.gone],
            "hybrid_gap": self.hybrid_gap.to_dict() if self.hybrid_gap else None,
        }


def _finding(entry: RemediationItem) -> Finding:
    item = entry.item
    return Finding(entry.priority.value, item.finding.primitive, item.location, item.detail)


def _urgent(items: Iterable[DiscoveryItem], primitive: str | None) -> list[Finding]:
    wanted = classify(primitive).primitive if primitive else None
    plan = build_remediation_plan(list(items), include_test_paths=True)
    return [
        _finding(entry)
        for entry in plan
        if entry.priority in (Priority.P0, Priority.P1) and wanted in (None, entry.item.finding.primitive)
    ]


def _said(detail: str) -> str:
    """A detail without the file that led there, whose name depends on the folder that was scanned."""
    return detail.partition(", used in ")[0]


def _count(number: int, what: str = "finding") -> str:
    return f"{number} {what}{'' if number == 1 else 's'}"


def _earlier(report: dict[str, Any], path: Path, primitive: str | None) -> list[Finding]:
    """The P0 and P1 findings an earlier report has for this file or folder.

    A report names files from the folder it scanned, so `infra/nginx.conf` there and
    `/srv/app/infra/nginx.conf` here are the same file.
    """
    wanted = classify(primitive).primitive if primitive else None
    here = PurePosixPath(path.resolve().as_posix())
    plan = report.get("remediation_plan")
    found: list[Finding] = []
    for entry in plan if isinstance(plan, list) else []:
        discovery = entry.get("discovery") if isinstance(entry, dict) else None
        if not isinstance(discovery, dict) or entry.get("priority") not in ("P0", "P1"):
            continue
        location, source = str(discovery.get("location", "")), str(discovery.get("source", ""))
        name = split_location(location, source)[0]
        parts = PurePosixPath(name.split(" (", 1)[0]).parts
        same = bool(parts) and here.parts[-len(parts) :] == parts
        # A report can hold any text, so a name that leads out of the folder is not followed.
        plain = bool(parts) and not name.startswith("/") and ".." not in parts
        inside = plain and path.is_dir() and (path / PurePosixPath(*parts)).exists()
        verdict = discovery.get("finding")
        named = str(verdict.get("primitive", "")) if isinstance(verdict, dict) else ""
        if (same or inside) and wanted in (None, named):
            found.append(Finding(str(entry["priority"]), named, location, str(discovery.get("detail", ""))))
    return found


def verify_path(
    path: str | Path,
    *,
    primitive: str | None = None,
    before: dict[str, Any] | None = None,
    within: Path | None = None,
) -> FixCheck:
    """Scan a changed file or folder again.

    Args:
        path: The file or folder that was changed.
        primitive: Look only at this algorithm, such as `sha-1`.
        before: An earlier JSON report. Its findings for this path have to be gone.
        within: Read no file outside this folder. A source file is checked together with the
            project it belongs to, since a helper in another file can be the reason for a finding.

    Raises:
        FileNotFoundError: If there is nothing at path.
    """
    target = Path(path)
    if not target.exists():
        raise FileNotFoundError(f"Path not found: {path}")
    shown = str(path)
    if target.is_file():
        reason = why_not_read(target.resolve())
        if reason:
            return FixCheck(shown, "file", NOT_CHECKED, f"Not checked: {reason}")

    scan = partial(scan_file_in_project, within=within) if target.is_file() else scan_path
    now = _urgent(scan(target, include_tests=True), primitive)
    if before is None:
        if now:
            return FixCheck(shown, "file", NOT_FIXED, f"{_count(len(now))} still to fix", tuple(now))
        return FixCheck(shown, "file", FIXED, "A new scan finds nothing left that needs work soon")

    # Lines move when a file is edited, so findings are matched by what they say and counted.
    left = Counter((f.primitive, _said(f.detail)) for f in now)
    gone: list[Finding] = []
    earlier = _earlier(before, target, primitive)
    for finding in earlier:
        key = (finding.primitive, _said(finding.detail))
        if left[key] > 0:
            left[key] -= 1
        else:
            gone.append(finding)
    if not earlier:
        return FixCheck(
            shown,
            "file",
            NOT_CHECKED,
            "Not checked: the earlier report has no urgent finding for this path, so there is nothing to compare",
            tuple(now),
        )
    if now:
        return FixCheck(
            shown,
            "file",
            NOT_FIXED,
            f"{_count(len(gone))} of the earlier report gone, {_count(len(now))} still to fix",
            tuple(now),
            tuple(gone),
        )
    return FixCheck(
        shown, "file", FIXED, f"All {_count(len(gone))} of the earlier report are gone", (), tuple(gone)
    )


def verify_host(target: str, *, timeout: float = 5.0, addresses: tuple[str, ...] | None = None) -> FixCheck:
    """Ask a server again. A target that starts with `ssh://` is an SSH server, any other is TLS."""
    if target.strip().lower().startswith("ssh://"):
        kind = "ssh"
        host, port = parse_ssh_target(target)
        shown = f"ssh://{host}:{port}"
        probe, items = discover_ssh_endpoint(target, timeout=timeout, addresses=addresses)
        works = f"offers {probe.mlkem_kex_algorithms[0]}" if probe.mlkem_kex_algorithms else ""
    else:
        kind = "tls"
        host, port, _ = parse_endpoint_target(target)
        shown = f"{host}:{port}"
        probe, items = discover_tls_endpoint(target, timeout=timeout, addresses=addresses)
        works = f"agrees on {probe.negotiated_group}"
    if probe.error:
        return FixCheck(shown, kind, NOT_CHECKED, f"Not checked: {probe.error}")

    urgent = _urgent(items, None)
    broken = [f for f in urgent if f.priority == Priority.P0.value]
    gap = probe.hybrid_gap
    if gap:
        return FixCheck(shown, kind, NOT_FIXED, str(gap), tuple(urgent), hybrid_gap=gap)
    if broken:
        return FixCheck(
            shown,
            kind,
            NOT_FIXED,
            f"The server {works}, but {_count(len(broken))} cannot wait",
            tuple(urgent),
        )
    rest = f". {_count(len(urgent))} for later" if urgent else ""
    return FixCheck(shown, kind, FIXED, f"The server {works}{rest}", tuple(urgent))
