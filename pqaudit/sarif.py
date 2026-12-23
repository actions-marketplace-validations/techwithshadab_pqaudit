"""SARIF 2.1.0 exporter for GitHub Code Scanning and IDE security panels."""

from __future__ import annotations

import json
import re
from typing import Any

from . import __version__
from .report import AuditReport
from .risk import Priority, RemediationItem

_SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
_INFO_URI = "https://github.com/techwithshadab/pqaudit"


def _sarif_level(priority: Priority) -> str:
    if priority in (Priority.P0, Priority.P1):
        return "error"
    if priority is Priority.P2:
        return "warning"
    return "note"


def _rule_id(entry: RemediationItem) -> str:
    slug = re.sub(r"[^A-Z0-9]+", "-", entry.item.finding.primitive.upper()).strip("-")
    prefix = "PQAUDIT-HNDL" if entry.hndl_at_risk else f"PQAUDIT-{entry.priority.value}"
    return f"{prefix}-{slug or 'CRYPTO'}"


def _split_uri_and_line(location: str) -> tuple[str, int | None]:
    # Strip trailing parenthetical manifest package suffix like `requirements.txt (rsa)`
    cleaned = re.sub(r"\s+\([^)]+\)$", "", location)
    # Strip cert chain fragment like `server.pem#1`
    cleaned = cleaned.split("#", 1)[0]
    match = re.match(r"^(.*):(\d+)$", cleaned)
    if match and not match.group(1).endswith(":"):
        # Avoid treating `host:443` TLS endpoint port as a file line number
        uri_candidate, num = match.group(1), int(match.group(2))
        if "/" in uri_candidate or "." in Path_suffix(uri_candidate):
            return (uri_candidate, num)
    return (cleaned, None)


def Path_suffix(value: str) -> str:
    idx = value.rfind(".")
    if idx == -1:
        return ""
    suffix = value[idx:]
    # Exclude TLDs like .com/.org/.example when there is no path separator and suffix is TLD-like
    if "/" not in value and suffix.lower() in (".com", ".org", ".net", ".io", ".gov", ".edu", ".example", ".local"):
        return ""
    return suffix


def build_sarif(report: AuditReport) -> dict[str, Any]:
    """Build a SARIF 2.1.0 dictionary from an AuditReport (actionable findings only)."""
    rules_by_id: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for entry in report.plan:
        if entry.priority is Priority.OK:
            continue
        rid = _rule_id(entry)
        d = entry.item
        finding = d.finding

        if rid not in rules_by_id:
            rules_by_id[rid] = {
                "id": rid,
                "name": finding.primitive,
                "shortDescription": {
                    "text": f"{entry.priority.label}: {finding.primitive} ({finding.exposure.value})"
                },
                "fullDescription": {
                    "text": f"{finding.rationale} Replace with: {finding.replacement}."
                },
                "help": {
                    "text": f"Recommended action: {entry.next_step}\nEffort: {entry.effort.estimate}",
                },
                "properties": {
                    "tags": [
                        "security",
                        "post-quantum",
                        "cryptography",
                        finding.exposure.value,
                    ],
                    "pqaudit:priority": entry.priority.value,
                },
            }

        uri, line_no = _split_uri_and_line(d.location)
        phys_loc: dict[str, Any] = {"artifactLocation": {"uri": uri}}
        if line_no is not None and d.source in ("code", "ssh_key"):
            phys_loc["region"] = {"startLine": line_no}

        state: dict[str, str] = {}
        if report.baseline is not None:
            new = report.baseline.is_new(d.source, d.location, finding.primitive)
            state = {"baselineState": "new" if new else "unchanged"}

        results.append({
            **state,
            "ruleId": rid,
            "level": _sarif_level(entry.priority),
            "message": {
                "text": (
                    f"[{entry.priority.label}] {d.detail}. {entry.reason} "
                    f"Action: {entry.next_step}"
                )
            },
            "locations": [{"physicalLocation": phys_loc}],
            "properties": {
                "pqaudit:priority": entry.priority.value,
                "pqaudit:effort": entry.effort.value,
                "pqaudit:hndl_at_risk": entry.hndl_at_risk,
                "pqaudit:source": d.source,
            },
        })

    return {
        "$schema": _SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "pqaudit",
                        "version": __version__,
                        "informationUri": _INFO_URI,
                        "rules": list(rules_by_id.values()),
                    }
                },
                "results": results,
            }
        ],
    }


def render_sarif(report: AuditReport) -> str:
    """Serialize an AuditReport as formatted SARIF 2.1.0 JSON."""
    return json.dumps(build_sarif(report), indent=2)
