"""Fleet target list parsing and opt-in Certificate Transparency (CT) discovery.

Pure Python standard library implementation supporting bulk HTTPS, STARTTLS,
and SSHv2 target files plus opt-in CT log subdomain discovery (e.g. crt.sh).
"""

from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
import re
from typing import Any
from urllib.parse import quote
import urllib.request

from . import __version__
from .tls import _create_ssl_context


_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
)
_SSH_PREFIXES = ("ssh://", "ssh:")


@dataclass(frozen=True)
class ParsedTargets:
    """Split, deduplicated fleet probe targets."""

    tls_targets: tuple[str, ...] = ()
    ssh_targets: tuple[str, ...] = ()

    @property
    def total(self) -> int:
        return len(self.tls_targets) + len(self.ssh_targets)


def parse_targets_text(text: str) -> ParsedTargets:
    """Parse bulk target text (one endpoint per line, '#' comments ignored).

    Supported line formats:
      - TLS / HTTPS: `example.com`, `api.example.com:8443`, `https://example.com`
      - Mail TLS / STARTTLS: `smtp://mail.example.com:587`, `smtps://mail.example.com:465`,
        `imap://mail.example.com:143`, `imaps://mail.example.com:993`, `pop3://...`, `pop3s://...`
      - SSHv2: `ssh://git.example.com:22`, `ssh:bastion.example.com`, `ssh bastion.example.com:2222`
    """
    tls_seen: dict[str, None] = {}
    ssh_seen: dict[str, None] = {}

    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        low = line.lower()
        if low.startswith("ssh "):
            target = line[4:].strip()
            if target:
                ssh_seen.setdefault(target, None)
        elif low.startswith(_SSH_PREFIXES):
            target = line[4:].strip() if low.startswith("ssh:") and not low.startswith("ssh://") else line
            if target:
                ssh_seen.setdefault(target, None)
        else:
            tls_seen.setdefault(line, None)

    return ParsedTargets(
        tls_targets=tuple(tls_seen.keys()),
        ssh_targets=tuple(ssh_seen.keys()),
    )


def load_targets_file(path: str | Path) -> ParsedTargets:
    """Load and parse a newline-delimited fleet targets file."""
    target_path = Path(path)
    if not target_path.is_file():
        raise FileNotFoundError(f"Targets file not found: {path}")
    return parse_targets_text(target_path.read_text(encoding="utf-8"))


def _normalize_domain(domain: str) -> str:
    cleaned = domain.strip().lower().rstrip(".")
    if cleaned.startswith("https://"):
        cleaned = cleaned[8:]
    elif cleaned.startswith("http://"):
        cleaned = cleaned[7:]
    cleaned = cleaned.split("/", 1)[0].split(":", 1)[0]
    if cleaned.startswith("*."):
        cleaned = cleaned[2:]
    if not _DOMAIN_RE.match(cleaned):
        raise ValueError(f"Invalid domain for CT discovery: {domain!r}")
    return cleaned


def extract_ct_hostnames(
    entries: list[dict[str, Any]] | tuple[dict[str, Any], ...],
    domain: str,
    *,
    max_hosts: int = 50,
) -> tuple[str, ...]:
    """Extract deduplicated, valid public hostnames under `domain` from CT JSON entries."""
    base = _normalize_domain(domain)
    suffix = "." + base
    found: set[str] = set()

    for entry in entries:
        if not isinstance(entry, dict):
            continue
        candidates: list[str] = []
        for field in ("name_value", "common_name"):
            val = entry.get(field)
            if isinstance(val, str):
                candidates.extend(val.splitlines())
        for raw in candidates:
            host = raw.strip().lower().rstrip(".")
            if not host or "@" in host or " " in host:
                continue
            if host.startswith("*."):
                # Map wildcard SAN (*.sub.example.com) to sub.example.com if valid
                host = host[2:]
            if host == base or host.endswith(suffix):
                if _DOMAIN_RE.match(host):
                    found.add(host)

    ordered = sorted(found, key=lambda h: (0 if h == base else 1, len(h), h))
    limit = max(1, int(max_hosts))
    return tuple(ordered[:limit])


def discover_ct_hosts(
    domain: str,
    *,
    timeout: float = 10.0,
    max_hosts: int = 50,
    base_url: str = "https://crt.sh/",
) -> tuple[str, ...]:
    """Opt-in Certificate Transparency subdomain discovery via CT log JSON API (crt.sh)."""
    base = _normalize_domain(domain)
    query = quote(f"%.{base}", safe="")
    url = f"{base_url.rstrip('/')}/?q={query}&output=json"

    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": f"pqaudit/{__version__} (+https://github.com/techwithshadab/pqaudit)",
            "Accept": "application/json",
        },
    )
    try:
        ctx = _create_ssl_context(verify=True)
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
    except Exception as exc:
        raise RuntimeError(f"CT discovery request failed for {base}: {exc}") from exc

    if not raw.strip():
        return (base,)
    try:
        data = json.loads(raw)
    except (json.JSONDecodeError, RecursionError) as exc:
        raise RuntimeError(f"CT discovery returned invalid JSON for {base}: {exc}") from exc

    if not isinstance(data, list):
        raise RuntimeError(f"Unexpected CT response format for {base}")

    hosts = extract_ct_hostnames(data, base, max_hosts=max_hosts)
    return hosts if hosts else (base,)
