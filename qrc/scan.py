"""Minimal environment scan for Python runtime and TLS-related packages."""

from dataclasses import dataclass
from importlib import metadata
import platform
import re
from typing import Iterable


_TLS_PACKAGES: frozenset[str] = frozenset({
    "acme",
    "aiohttp",
    "aioquic",
    "asn1crypto",
    "certbot",
    "certifi",
    "certvalidator",
    "cryptography",
    "httpcore",
    "httpx",
    "m2crypto",
    "oscrypto",
    "pem",
    "pip-system-certs",
    "pyasn1",
    "pyasn1-modules",
    "pycurl",
    "pyopenssl",
    "python-certifi-win32",
    "requests",
    "service-identity",
    "tlslite",
    "tlslite-ng",
    "trustme",
    "truststore",
    "urllib3",
})

_TLS_TOKENS: frozenset[str] = frozenset({
    "cert",
    "certs",
    "dtls",
    "openssl",
    "ssl",
    "tls",
    "x509",
})

_TLS_SUBSTRINGS: tuple[str, ...] = (
    "certifi",
    "openssl",
    "pyssl",
    "pytls",
    "tlslite",
    "x509",
)


@dataclass(frozen=True)
class InstalledPackage:
    name: str
    version: str


@dataclass(frozen=True)
class ScanResult:
    python_version: str
    openssl_version: str | None
    tls_packages: tuple[InstalledPackage, ...]


def _normalize_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def is_tls_package(name: str) -> bool:
    """Return True if a distribution name is known or likely to be TLS-related."""
    normalized = _normalize_name(name)
    if normalized in _TLS_PACKAGES:
        return True
    if any(sub in normalized for sub in _TLS_SUBSTRINGS):
        return True
    tokens = set(normalized.split("-"))
    return bool(tokens & _TLS_TOKENS)


def _openssl_version() -> str | None:
    try:
        import ssl
    except ImportError:
        return None
    return getattr(ssl, "OPENSSL_VERSION", None)


def _installed_distributions() -> Iterable[tuple[str, str]]:
    for dist in metadata.distributions():
        name = dist.metadata.get("Name") if dist.metadata else None
        if name:
            yield (name, dist.version)


def scan_environment(
    packages: Iterable[tuple[str, str]] | None = None,
) -> ScanResult:
    """Inspect the Python runtime and installed TLS-related packages."""
    python_version = platform.python_version()
    openssl_version = _openssl_version()

    source = _installed_distributions() if packages is None else packages
    seen: dict[str, InstalledPackage] = {}
    for name, version in source:
        if not is_tls_package(name):
            continue
        key = _normalize_name(name)
        if key not in seen:
            seen[key] = InstalledPackage(name=name, version=version)

    tls_packages = tuple(sorted(seen.values(), key=lambda p: p.name.lower()))
    return ScanResult(
        python_version=python_version,
        openssl_version=openssl_version,
        tls_packages=tls_packages,
    )
