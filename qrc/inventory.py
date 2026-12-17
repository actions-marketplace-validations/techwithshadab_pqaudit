"""Unified cryptographic discovery inventory data structures."""

from dataclasses import dataclass
from typing import Any

from .classify import Finding, classify


@dataclass(frozen=True)
class DiscoveryItem:
    """A single cryptographic asset or primitive discovered during a scan."""

    source: str
    location: str
    primitive: str
    finding: Finding
    detail: str
    internet_facing: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "location": self.location,
            "primitive": self.primitive,
            "detail": self.detail,
            "internet_facing": self.internet_facing,
            "finding": self.finding.to_dict(),
        }


def make_discovery(
    *,
    source: str,
    location: str,
    primitive: str,
    detail: str,
    internet_facing: bool = False,
) -> DiscoveryItem:
    """Create a DiscoveryItem with its primitive automatically classified."""
    return DiscoveryItem(
        source=source,
        location=location,
        primitive=primitive,
        finding=classify(primitive),
        detail=detail,
        internet_facing=internet_facing,
    )
