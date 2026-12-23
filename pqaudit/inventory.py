"""Unified cryptographic discovery inventory and suppression audit structures."""

from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Any

from .classify import Finding, classify

# Appears in a finding's detail when a TLS server supports a hybrid group but
# picked a classical one. The recommended fix is different: an order change, not
# an upgrade.
PREFERS_CLASSICAL_NOTE = "server prefers it over the supported hybrid group"

# Appears when a config lists a classical key exchange behind a hybrid one. That is what the
# recommended fix looks like, so telling the reader to turn hybrid on would be wrong.
BEHIND_HYBRID_NOTE = "comes after the hybrid one, for clients that cannot do hybrid"

# Appears when an IPsec connection insists on a preshared key that keeps its tunnels safe (RFC 8784).
PPK_NOTE = "covered by a required post-quantum preshared key, RFC 8784"

_IGNORE_RE = re.compile(r"pqaudit:\s*ignore\b(.*)$", re.IGNORECASE)
_REASON_QUOTED_RE = re.compile(r"""reason\s*=\s*(?:"([^"]+)"|'([^']+)'|(\S+))""", re.IGNORECASE)


def extract_ignore_reason(line: str) -> str | None:
    """Return the suppression reason if line contains `pqaudit: ignore`, else None."""
    match = _IGNORE_RE.search(line)
    if not match:
        return None
    tail = match.group(1).strip()
    if not tail:
        return "unspecified"
    rm = _REASON_QUOTED_RE.search(tail)
    if rm:
        return (rm.group(1) or rm.group(2) or rm.group(3) or "unspecified").strip()
    cleaned = tail.lstrip(":- ").strip()
    return cleaned or "unspecified"


@dataclass(frozen=True)
class SuppressedFinding:
    """Audit trail record for a finding suppressed via inline `# pqaudit: ignore`."""

    location: str
    primitive: str
    reason: str
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "location": self.location,
            "primitive": self.primitive,
            "reason": self.reason,
            "detail": self.detail,
        }


@dataclass(frozen=True)
class DiscoveryItem:
    """A single cryptographic asset or primitive discovered during a scan."""

    source: str
    location: str
    primitive: str
    finding: Finding
    detail: str
    internet_facing: bool = False
    confidence: str = "high"

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "location": self.location,
            "primitive": self.primitive,
            "detail": self.detail,
            "internet_facing": self.internet_facing,
            "confidence": self.confidence,
            "finding": self.finding.to_dict(),
        }


def make_discovery(
    *,
    source: str,
    location: str,
    primitive: str,
    detail: str,
    internet_facing: bool = False,
    confidence: str = "high",
) -> DiscoveryItem:
    """Create a DiscoveryItem with its primitive automatically classified."""
    return DiscoveryItem(
        source=source,
        location=location,
        primitive=primitive,
        finding=classify(primitive),
        detail=detail,
        internet_facing=internet_facing,
        confidence=confidence,
    )


# Sources whose locations are files. Everything else is `host:port`, where the number is no line.
_FILE_SOURCES = frozenset(
    "ai_mcp ai_nhi certificate cloud_iac code config lockfile manifest ssh_key".split()
)


def split_location(location: str, source: str) -> tuple[str, int | None]:
    """Split `src/app.py:12` into the file and the line. A host keeps its port."""
    match = re.fullmatch(r"(?!arn:)(.+):(\d{1,9})", location) if source in _FILE_SOURCES else None
    return (match[1], int(match[2])) if match else (location, None)
