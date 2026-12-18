"""Environment scan for Python runtime, OpenSSL, TLS, and cryptography packages."""

from collections.abc import Iterable
from dataclasses import dataclass
from importlib import metadata
import platform
import re

from .inventory import DiscoveryItem, make_discovery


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
    "httpx2",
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

# Maps normalized Python package name -> (primary primitive to classify, plain-language note)
CRYPTO_PACKAGE_HINTS: dict[str, tuple[str, str]] = {
    "rsa": ("rsa", "Pure-Python RSA library; review all RSA encryption and signing paths"),
    "ecdsa": ("ecdsa", "Pure-Python ECDSA library; vulnerable to Shor's algorithm"),
    "pyopenssl": ("ecdh", "OpenSSL wrapper for TLS/X.509; depends on underlying OpenSSL PQC support"),
    "cryptography": ("ecdh", "Core crypto/X.509 library; audit RSA/EC usage and upgrade OpenSSL for PQC"),
    "paramiko": ("ecdh", "SSHv2 implementation; check for hybrid post-quantum key exchange support"),
    "asyncssh": ("ecdh", "Async SSHv2 library; enable hybrid post-quantum key exchange when available"),
    "pynacl": ("ed25519", "libsodium bindings (Curve25519/Ed25519); plan migration for asymmetric ops"),
    "pycryptodome": ("rsa", "General-purpose crypto library; audit RSA/ECC and AES key sizes"),
    "pycryptodomex": ("rsa", "General-purpose crypto library; audit RSA/ECC and AES key sizes"),
    "pyjwt": ("rsa", "JWT signing library; review RS*/ES* asymmetric token signing algorithms"),
    "python-jose": ("rsa", "JOSE/JWT library; review asymmetric signing and key wrapping algorithms"),
    "authlib": ("rsa", "OAuth/JOSE library; review RSA/ECDSA token signing and TLS settings"),
    "jwcrypto": ("rsa", "JWK/JWS/JWE library; review RSA/EC key algorithms"),
    "m2crypto": ("rsa", "Legacy OpenSSL wrapper; plan migration to actively maintained PQC-capable stack"),
    "tlslite": ("ecdh", "Pure-Python TLS library; review supported TLS versions and key exchange"),
    "tlslite-ng": ("ecdh", "Pure-Python TLS library; review supported TLS versions and key exchange"),
    "aioquic": ("x25519", "QUIC/HTTP3 TLS stack; track hybrid ML-KEM key exchange support"),
    "liboqs-python": ("ml-kem", "Post-quantum Open Quantum Safe (liboqs) bindings installed"),
    "oqs": ("ml-kem", "Post-quantum Open Quantum Safe (liboqs) bindings installed"),
    "pqcrypto": ("ml-kem", "Post-quantum cryptography package installed"),
    "kyber-py": ("ml-kem", "ML-KEM / Kyber implementation installed"),
    "httpx": ("ecdh", "Python HTTP/TLS client library; negotiates TLS via OpenSSL (upgrade OpenSSL 3.5+ for hybrid PQC)"),
    "httpx2": ("ecdh", "Python HTTP/TLS client library (httpx2); negotiates TLS via OpenSSL (upgrade OpenSSL 3.5+ for hybrid PQC)"),
    "aiohttp": ("ecdh", "Python async HTTP/TLS library; negotiates TLS via OpenSSL (upgrade OpenSSL 3.5+ for hybrid PQC)"),
    "urllib3": ("ecdh", "Python HTTP/TLS transport library; negotiates TLS via OpenSSL (upgrade OpenSSL 3.5+ for hybrid PQC)"),
    "eth-account": ("secp256k1", "Ethereum account signing library using secp256k1 ECDSA"),
    "eth-keys": ("secp256k1", "Ethereum secp256k1 key management library"),
    "coincurve": ("secp256k1", "Python libsecp256k1 bindings (Shor-vulnerable ECC)"),
}


@dataclass(frozen=True)
class InstalledPackage:
    name: str
    version: str


@dataclass(frozen=True)
class ScanResult:
    python_version: str
    openssl_version: str | None
    tls_packages: tuple[InstalledPackage, ...]

    def to_dict(self) -> dict[str, object]:
        return {
            "python_version": self.python_version,
            "openssl_version": self.openssl_version,
            "tls_packages": [
                {"name": pkg.name, "version": pkg.version} for pkg in self.tls_packages
            ],
        }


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


def is_crypto_package(name: str) -> bool:
    """Return True if a distribution name is a known cryptography library."""
    return _normalize_name(name) in CRYPTO_PACKAGE_HINTS


def _openssl_version() -> str | None:
    try:
        import ssl
    except ImportError:
        return None
    return getattr(ssl, "OPENSSL_VERSION", None)


def _parse_openssl_semver(version_str: str | None) -> tuple[int, int, int] | None:
    if not version_str:
        return None
    match = re.search(r"OpenSSL\s+(\d+)\.(\d+)\.(\d+)", version_str)
    if not match:
        return None
    return (int(match.group(1)), int(match.group(2)), int(match.group(3)))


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


def discover_environment(
    packages: Iterable[tuple[str, str]] | None = None,
    openssl_version: str | None = None,
) -> tuple[DiscoveryItem, ...]:
    """Discover and classify cryptographic dependencies in the Python environment."""
    items: list[DiscoveryItem] = []

    ssl_ver = _openssl_version() if openssl_version is None else openssl_version
    semver = _parse_openssl_semver(ssl_ver)
    if semver is not None:
        if semver >= (3, 5, 0):
            items.append(
                make_discovery(
                    source="environment",
                    location="python:ssl",
                    primitive="x25519mlkem768",
                    detail=f"{ssl_ver} includes native NIST ML-KEM/ML-DSA support; verify hybrid groups are enabled",
                )
            )
        else:
            items.append(
                make_discovery(
                    source="environment",
                    location="python:ssl",
                    primitive="ecdh",
                    detail=(
                        f"{ssl_ver} predates native OpenSSL 3.5 PQC support; "
                        "TLS handshakes default to classical key exchange"
                    ),
                )
            )

    source = list(_installed_distributions() if packages is None else packages)
    seen: set[str] = set()
    for name, version in sorted(source, key=lambda pair: pair[0].lower()):
        norm = _normalize_name(name)
        if norm in seen:
            continue
        seen.add(norm)
        if norm in CRYPTO_PACKAGE_HINTS:
            primitive, note = CRYPTO_PACKAGE_HINTS[norm]
            items.append(
                make_discovery(
                    source="environment",
                    location=f"python:{name}=={version}",
                    primitive=primitive,
                    detail=note,
                )
            )

    return tuple(items)
