"""SBOM-to-CBOM enrichment for CycloneDX and SPDX JSON SBOMs (pure Python stdlib)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .filescan import (
    _DOTNET_CRYPTO_DEPS,
    _GO_CRYPTO_DEPS,
    _JAVA_CRYPTO_DEPS,
    _JS_CRYPTO_DEPS,
    _PHP_CRYPTO_DEPS,
    _RUBY_CRYPTO_DEPS,
    _RUST_CRYPTO_DEPS,
)
from .inventory import DiscoveryItem, make_discovery
from .report import AuditReport
from .risk import build_remediation_plan, resolve_horizon
from .scan import CRYPTO_PACKAGE_HINTS, _normalize_name, scan_environment


_NATIVE_CRYPTO_DEPS: dict[str, tuple[str, str]] = {
    "openssl": ("ecdh", "Native OpenSSL library; upgrade to OpenSSL 3.5+ for native FIPS 203/204/205"),
    "libssl": ("ecdh", "Native OpenSSL libssl; upgrade to OpenSSL 3.5+ for hybrid ML-KEM TLS"),
    "libcrypto": ("rsa", "Native OpenSSL libcrypto; audit classical asymmetric algorithms and upgrade to 3.5+"),
    "boringssl": ("x25519mlkem768", "Google BoringSSL with native hybrid X25519MLKEM768 support"),
    "aws-lc": ("x25519mlkem768", "AWS-LC cryptographic library with native NIST ML-KEM support"),
    "liboqs": ("ml-kem", "Open Quantum Safe liboqs post-quantum cryptography library"),
    "libsodium": ("ed25519", "libsodium classical Curve25519/Ed25519/ChaCha20 library; track asymmetric migration"),
    "wolfssl": ("ecdh", "wolfSSL TLS/crypto library; enable hybrid ML-KEM support"),
    "mbedtls": ("ecdh", "Mbed TLS library; audit classical RSA/ECDH usage"),
    "gnutls": ("ecdh", "GnuTLS library; verify hybrid PQC key exchange availability"),
    "libsecp256k1": ("secp256k1", "Bitcoin/Web3 secp256k1 elliptic-curve library"),
}


def _match_sbom_component(
    name: str,
    version: str,
    purl: str,
    sbom_label: str,
) -> DiscoveryItem | None:
    """Match a single SBOM component against multi-ecosystem crypto dependency tables."""
    low = name.strip().lower()
    norm = _normalize_name(name)
    purl_low = purl.lower()
    ver_note = f"=={version}" if version else ""
    loc = f"{sbom_label} ({name}{ver_note})"

    def _emit(primitive: str, detail: str) -> DiscoveryItem:
        return make_discovery(
            source="sbom",
            location=loc,
            primitive=primitive,
            detail=detail,
            confidence="medium",
        )

    # Check ecosystem-specific PURL prefix first when available
    if purl_low.startswith("pkg:pypi/") or not purl_low:
        if norm in CRYPTO_PACKAGE_HINTS:
            prim, note = CRYPTO_PACKAGE_HINTS[norm]
            return _emit(prim, f"SBOM Python component `{name}{ver_note}`: {note}")

    if purl_low.startswith("pkg:npm/") or not purl_low:
        if low in _JS_CRYPTO_DEPS:
            prim, note = _JS_CRYPTO_DEPS[low]
            return _emit(prim, f"SBOM npm component `{name}{ver_note}`: {note}")

    if purl_low.startswith("pkg:golang/") or not purl_low:
        for prefix, (prim, note) in _GO_CRYPTO_DEPS.items():
            if low == prefix.lower() or low.startswith(prefix.lower() + "/"):
                return _emit(prim, f"SBOM Go component `{name}{ver_note}`: {note}")

    if purl_low.startswith("pkg:cargo/") or not purl_low:
        if low in _RUST_CRYPTO_DEPS:
            prim, note = _RUST_CRYPTO_DEPS[low]
            return _emit(prim, f"SBOM Rust crate `{name}{ver_note}`: {note}")

    if purl_low.startswith("pkg:maven/") or not purl_low:
        for prefix, (prim, note) in _JAVA_CRYPTO_DEPS.items():
            if low.startswith(prefix.lower()) or prefix.lower() in low:
                return _emit(prim, f"SBOM Maven component `{name}{ver_note}`: {note}")

    if purl_low.startswith("pkg:nuget/") or not purl_low:
        for pkg_key, (note, prim) in _DOTNET_CRYPTO_DEPS.items():
            if pkg_key.lower() in low:
                return _emit(prim, f"SBOM NuGet component `{name}{ver_note}`: {note}")

    if purl_low.startswith("pkg:gem/") or not purl_low:
        if low in _RUBY_CRYPTO_DEPS:
            prim, note = _RUBY_CRYPTO_DEPS[low]
            return _emit(prim, f"SBOM Ruby gem `{name}{ver_note}`: {note}")

    if purl_low.startswith("pkg:composer/") or not purl_low:
        if low in _PHP_CRYPTO_DEPS:
            prim, note = _PHP_CRYPTO_DEPS[low]
            return _emit(prim, f"SBOM Composer package `{name}{ver_note}`: {note}")

    # Native / OS C/C++ crypto libraries (deb, rpm, apk, generic, conan, etc.)
    for lib_key, (prim, note) in _NATIVE_CRYPTO_DEPS.items():
        if low == lib_key or low.startswith(lib_key + "-") or low.startswith(lib_key + "."):
            return _emit(prim, f"SBOM native component `{name}{ver_note}`: {note}")

    return None


def discover_from_sbom_dict(
    data: dict[str, Any],
    sbom_label: str = "sbom.json",
) -> tuple[DiscoveryItem, ...]:
    """Extract cryptographic DiscoveryItems from a CycloneDX or SPDX JSON SBOM dict."""
    if not isinstance(data, dict):
        raise ValueError("SBOM JSON root must be an object")

    raw_components: list[tuple[str, str, str]] = []

    # CycloneDX format
    if isinstance(data.get("components"), list):
        for comp in data["components"]:
            if not isinstance(comp, dict):
                continue
            name = str(comp.get("name") or "").strip()
            group = str(comp.get("group") or "").strip()
            full_name = f"{group}/{name}" if group and not name.startswith(group) else name
            version = str(comp.get("version") or "").strip()
            purl = str(comp.get("purl") or "").strip()
            if full_name:
                raw_components.append((full_name, version, purl))

    # SPDX format
    elif isinstance(data.get("packages"), list):
        for pkg in data["packages"]:
            if not isinstance(pkg, dict):
                continue
            name = str(pkg.get("name") or "").strip()
            version = str(pkg.get("versionInfo") or "").strip()
            purl = ""
            for ref in pkg.get("externalRefs") or ():
                if isinstance(ref, dict) and ref.get("referenceType") == "purl":
                    purl = str(ref.get("referenceLocator") or "").strip()
                    break
            if name:
                raw_components.append((name, version, purl))
    else:
        raise ValueError("Unsupported SBOM format: expected CycloneDX 'components' or SPDX 'packages'")

    items: list[DiscoveryItem] = []
    seen_locs: set[str] = set()
    for name, version, purl in raw_components:
        item = _match_sbom_component(name, version, purl, sbom_label)
        if item and item.location not in seen_locs:
            seen_locs.add(item.location)
            items.append(item)

    return tuple(items)


def enrich_sbom_file(
    sbom_path: str | Path,
    *,
    data_lifetime_years: float = 5.0,
    quantum_horizon_years: float | None = None,
) -> AuditReport:
    """Load a CycloneDX or SPDX JSON SBOM file and build a PQC-enriched AuditReport."""
    path = Path(sbom_path)
    if not path.is_file():
        raise FileNotFoundError(f"SBOM file not found: {sbom_path}")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, RecursionError) as exc:
        raise ValueError(f"Invalid SBOM JSON in {sbom_path}: {exc}") from exc

    discoveries = discover_from_sbom_dict(data, sbom_label=path.name)
    horizon, reason = resolve_horizon(quantum_horizon_years)
    plan = build_remediation_plan(
        discoveries,
        data_lifetime_years=data_lifetime_years,
        quantum_horizon_years=horizon,
    )
    return AuditReport(
        environment=scan_environment(),
        data_lifetime_years=data_lifetime_years,
        quantum_horizon_years=horizon,
        horizon_reason=reason,
        plan=plan,
        scanned_paths=(str(path),),
    )
