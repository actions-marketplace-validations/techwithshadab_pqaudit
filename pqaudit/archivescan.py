"""Zero-dependency archive, JAR, wheel, and OCI container tarball scanner (pure stdlib).

Uses Python's built-in `zipfile` and `tarfile` modules with strict size and depth
bounds to inspect `.jar`, `.war`, `.whl`, `.zip`, `.tar`, `.tar.gz`, and `.tgz`
artifacts for embedded X.509 certificates, keys, crypto manifests, server configs, and
the cryptography libraries inside programs. Container images are put together layer by
layer in `images`.
"""

from __future__ import annotations

import base64
from collections.abc import Callable
import io
from pathlib import Path
import re
import tarfile
import zipfile

from .binaries import is_binary, scan_binary
from .configs import is_supported_config_file, scan_config_text
from .images import scan_image_folder, scan_image_tar
from .inventory import DiscoveryItem, make_discovery
from .libversions import judge

_ARCHIVE_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".jar",
        ".war",
        ".whl",
        ".zip",
        ".tar",
        ".tgz",
    }
)

MAX_ARCHIVE_BYTES = 500_000_000
MAX_IMAGE_BYTES = 8_000_000_000  # images are read as a stream, so size costs time and not memory
_MAX_BINARY_BYTES = 256_000_000
_MAX_ENTRIES = 20_000
_MAX_MEMBER_BYTES = 2_097_152  # 2 MiB per member
_MAX_NESTED_TAR_BYTES = 25_000_000
_MAX_DEPTH = 2

_EMBEDDED_LIB_HINTS: tuple[tuple[re.Pattern[str], str, str], ...] = (
    (
        re.compile(r"(?:^|/)bcprov(?![^/]*-\d)[^/]*\.jar$", re.I),
        "rsa",
        "Embedded Bouncy Castle JAR; verify BC 1.79+ for NIST PQC",
    ),
    (
        re.compile(r"(?:^|/)bcpkix[^/]*\.jar$", re.I),
        "rsa",
        "Embedded Bouncy Castle PKIX JAR; audit RSA/ECDSA certs",
    ),
    (
        re.compile(r"(?:^|/)libssl\.so(?:\.[0-9.]+)?$", re.I),
        "ecdh",
        "Embedded OpenSSL libssl shared library; verify OpenSSL 3.5+ for hybrid ML-KEM",
    ),
    (
        re.compile(r"(?:^|/)liboqs\.so(?:\.[0-9.]+)?$", re.I),
        "ml-kem",
        "Embedded Open Quantum Safe liboqs PQC library",
    ),
    (
        re.compile(r"(?:^|/)libsecp256k1\.so(?:\.[0-9.]+)?$", re.I),
        "secp256k1",
        "Embedded libsecp256k1 shared library",
    ),
)


def is_supported_archive_file(path: Path) -> bool:
    low = path.name.lower()
    return low.endswith(".tar.gz") or path.suffix.lower() in _ARCHIVE_EXTENSIONS


def _scan_member_bytes(
    archive_loc: str,
    member_name: str,
    raw: bytes,
    items: list[DiscoveryItem],
    seen_locs: set[str],
) -> None:
    """Inspect one extracted archive member's bytes for certs, keys, configs, or metadata."""
    from .filescan import (
        _PEM_KEY_HEADERS,
        _parse_openssh_private_key_type,
        _parse_pkcs8_private_key_algorithm,
        parse_x509_metadata,
        pem_blocks,
    )

    clean_member = member_name.lstrip("./")
    if not clean_member:
        return
    loc = f"{archive_loc}!/{clean_member}"
    basename = Path(clean_member).name.lower()
    suffix = Path(clean_member).suffix.lower()

    def _add(primitive: str, detail: str, *, internet_facing: bool = False, confidence: str = "high") -> None:
        key = f"{loc}|{primitive}"
        if key in seen_locs:
            return
        seen_locs.add(key)
        items.append(
            make_discovery(
                source="archive",
                location=loc,
                primitive=primitive,
                detail=detail,
                internet_facing=internet_facing,
                confidence=confidence,
            )
        )

    java = re.search(rb'(?m)^JAVA_VERSION="([\d._+]+)"', raw) if basename == "release" else None
    jar = re.match(r"bc(?:prov|-fips)-[\w.]*?-(\d+\.\d+(?:\.\d+)?)\.jar$", basename)
    if java or jar:
        says = (
            judge("Java", java[1].decode("ascii"))
            if java
            else judge("Bouncy Castle", jar[1]) if jar else None
        )
        if says is not None and not basename.startswith(
            "bc-fips"
        ):  # the FIPS build counts its versions its own way
            items.append(
                make_discovery(
                    source="binary", location=loc, primitive=says.primitive, detail=says.says,
                    confidence="medium" if says.ready else "low",
                )
            )  # fmt: skip
        return

    # 1. Binary DER X.509 certificate (.der / .cer starting with ASN.1 SEQUENCE 0x30 0x82)
    if suffix in (".der", ".cer", ".crt") and len(raw) > 16 and raw[:2] == b"\x30\x82":
        info = parse_x509_metadata(raw)
        if info.pubkey_primitive:
            bits = f"-{info.key_bits}" if info.key_bits else ""
            _add(
                info.pubkey_primitive,
                f"Embedded DER X.509 certificate ({info.pubkey_primitive.upper()}{bits})",
                internet_facing=True,
            )
        if info.sig_hash in ("md5", "sha-1"):
            _add(
                info.sig_hash,
                f"Embedded DER certificate signed with {info.sig_hash.upper()}",
                internet_facing=True,
            )
        return

    # Text-based member inspection
    is_cert_or_key = suffix in {".pem", ".crt", ".cer", ".pub", ".key"} or basename in {
        "authorized_keys",
        "id_rsa",
        "id_dsa",
        "id_ecdsa",
        "id_ed25519",
    }
    is_meta = basename in ("metadata", "manifest.mf", "pom.xml", "package.json")
    is_cfg = is_supported_config_file(Path(clean_member))

    if not (is_cert_or_key or is_meta or is_cfg):
        return

    text = raw.decode("utf-8", errors="ignore")

    if is_cfg:
        for cfg_item in scan_config_text(Path(clean_member), text, loc):
            _add(
                cfg_item.primitive,
                f"Embedded config: {cfg_item.detail}",
                internet_facing=cfg_item.internet_facing,
                confidence=cfg_item.confidence,
            )

    if is_cert_or_key:
        if "-----BEGIN CERTIFICATE-----" in text:
            for block in pem_blocks(text, "CERTIFICATE"):
                try:
                    der = base64.b64decode("".join(block.split()), validate=True)
                except Exception:
                    continue
                info = parse_x509_metadata(der)
                if info.pubkey_primitive:
                    bits = f"-{info.key_bits}" if info.key_bits else ""
                    _add(
                        info.pubkey_primitive,
                        f"Embedded PEM X.509 certificate ({info.pubkey_primitive.upper()}{bits})",
                        internet_facing=True,
                    )
                if info.sig_hash in ("md5", "sha-1"):
                    _add(
                        info.sig_hash,
                        f"Embedded PEM certificate signed with {info.sig_hash.upper()}",
                        internet_facing=True,
                    )

        if "-----BEGIN OPENSSH PRIVATE KEY-----" in text:
            algo = _parse_openssh_private_key_type(text) or "unknown-ssh-key"
            _add(algo, f"Embedded OpenSSH private key ({algo})")
        elif "-----BEGIN PRIVATE KEY-----" in text:
            algo = _parse_pkcs8_private_key_algorithm(text) or "unknown-pkcs8-key"
            _add(algo, f"Embedded PKCS#8 private key ({algo})")
        else:
            for header, (prim, detail) in _PEM_KEY_HEADERS.items():
                if header in text:
                    _add(prim, f"Embedded {detail}")

    if basename == "metadata":
        # Python wheel METADATA Requires-Dist inspection
        from .scan import CRYPTO_PACKAGE_HINTS, _normalize_name

        for m in re.finditer(r"(?m)^Requires-Dist:\s*([A-Za-z0-9_.-]+)", text):
            dep = m.group(1)
            norm = _normalize_name(dep)
            if norm in CRYPTO_PACKAGE_HINTS:
                prim, note = CRYPTO_PACKAGE_HINTS[norm]
                _add(prim, f"Wheel METADATA dependency `{dep}`: {note}", confidence="medium")

    elif basename == "manifest.mf":
        # Java JAR MANIFEST.MF cryptographic provider identification
        low_text = text.lower()
        if "bouncycastle" in low_text or "org.bouncycastle" in low_text:
            _add(
                "rsa",
                "Java JAR MANIFEST references Bouncy Castle; verify BC 1.79+ for NIST PQC",
                confidence="medium",
            )
        elif "nimbusds.jose" in low_text or "io.jsonwebtoken" in low_text:
            _add("rsa", "Java JAR MANIFEST references JOSE/JWT signing library", confidence="medium")


def _check_member_path_hints(
    archive_loc: str,
    member_name: str,
    items: list[DiscoveryItem],
    seen_locs: set[str],
) -> None:
    clean = member_name.lstrip("./")
    for pat, prim, detail in _EMBEDDED_LIB_HINTS:
        if pat.search(clean):
            loc = f"{archive_loc}!/{clean}"
            key = f"{loc}|{prim}"
            if key not in seen_locs:
                seen_locs.add(key)
                items.append(
                    make_discovery(
                        source="archive",
                        location=loc,
                        primitive=prim,
                        detail=detail,
                        confidence="medium",
                    )
                )


def _scan_zip_obj(
    zf: zipfile.ZipFile,
    archive_loc: str,
    items: list[DiscoveryItem],
    seen_locs: set[str],
) -> None:
    for count, info in enumerate(zf.infolist()):
        if count >= _MAX_ENTRIES:
            break
        if info.is_dir():
            continue
        _check_member_path_hints(archive_loc, info.filename, items, seen_locs)
        try:
            with zf.open(info) as member:
                start = member.read(16)
                if is_binary(start) and info.file_size <= _MAX_BINARY_BYTES:
                    items.extend(
                        scan_binary(start + member.read(_MAX_BINARY_BYTES), f"{archive_loc}!/{info.filename}")
                    )
                    continue
                if info.file_size > _MAX_MEMBER_BYTES:
                    continue
                raw = start + member.read(_MAX_MEMBER_BYTES)
        except Exception:
            continue
        _scan_member_bytes(archive_loc, info.filename, raw, items, seen_locs)


def _scan_tar_obj(
    tf: tarfile.TarFile,
    archive_loc: str,
    items: list[DiscoveryItem],
    seen_locs: set[str],
    depth: int = 0,
) -> None:
    for count, member in enumerate(tf.getmembers()):
        if count >= _MAX_ENTRIES:
            break
        if not member.isfile():
            continue
        _check_member_path_hints(archive_loc, member.name, items, seen_locs)

        # Handle nested OCI container image layer tarballs (e.g. docker save -> <hash>/layer.tar)
        low_name = member.name.lower()
        if (
            depth < _MAX_DEPTH
            and (low_name.endswith(".tar") or low_name.endswith(".tar.gz"))
            and member.size <= _MAX_NESTED_TAR_BYTES
        ):
            extracted = tf.extractfile(member)
            if extracted is not None:
                try:
                    layer_bytes = extracted.read(_MAX_NESTED_TAR_BYTES)
                    with tarfile.open(fileobj=io.BytesIO(layer_bytes), mode="r:*") as nested_tf:
                        _scan_tar_obj(
                            nested_tf,
                            f"{archive_loc}!/{member.name.lstrip('./')}",
                            items,
                            seen_locs,
                            depth=depth + 1,
                        )
                except Exception:
                    pass
            continue

        extracted = tf.extractfile(member)
        if extracted is None:
            continue
        try:
            start = extracted.read(16)
            if is_binary(start) and member.size <= _MAX_BINARY_BYTES:
                items.extend(
                    scan_binary(start + extracted.read(), f"{archive_loc}!/{member.name.lstrip('./')}")
                )
                continue
            if member.size > _MAX_MEMBER_BYTES:
                continue
            raw = start + extracted.read(_MAX_MEMBER_BYTES)
        except Exception:
            continue
        _scan_member_bytes(archive_loc, member.name, raw, items, seen_locs)


def _member_scan(location: str) -> Callable[[str, bytes], list[DiscoveryItem]]:
    def scan(name: str, raw: bytes) -> list[DiscoveryItem]:
        items: list[DiscoveryItem] = []
        seen: set[str] = set()
        _check_member_path_hints(location, name, items, seen)
        if raw:
            _scan_member_bytes(location, name, raw, items, seen)
        return items

    return scan


def _without_answered_hints(items: list[DiscoveryItem]) -> list[DiscoveryItem]:
    """A `libssl.so` that asks for a version check is no news once the version is known."""
    if any(i.source == "binary" and i.detail.startswith("OpenSSL ") for i in items):
        return [i for i in items if not i.detail.startswith("Embedded OpenSSL libssl")]
    return items


def is_tar(path: Path) -> bool:
    return path.name.lower().endswith((".tar", ".tar.gz", ".tgz"))


def scan_oci_folder(folder: Path, location: str) -> list[DiscoveryItem]:
    """Scan a container image kept as a folder, which `skopeo copy ... oci:folder` and buildx write."""
    return _without_answered_hints(scan_image_folder(folder, location, _member_scan))


def scan_archive_file(path: Path, location: str) -> list[DiscoveryItem]:
    """Scan a `.jar`, `.war`, `.whl`, `.zip`, `.tar`, or `.tar.gz` file safely."""
    try:
        if path.stat().st_size > (MAX_IMAGE_BYTES if is_tar(path) else MAX_ARCHIVE_BYTES):
            return []
    except OSError:
        return []

    items: list[DiscoveryItem] = []
    seen_locs: set[str] = set()

    if not is_tar(path):
        try:
            with zipfile.ZipFile(path, "r") as zf:
                _scan_zip_obj(zf, location, items, seen_locs)
        except Exception:
            return []
    else:
        try:
            with tarfile.open(path, "r:*") as tf:
                image = scan_image_tar(tf, location, _member_scan)
                if image is not None:
                    return _without_answered_hints(image)
                _scan_tar_obj(tf, location, items, seen_locs, depth=0)
        except Exception:
            return []

    return _without_answered_hints(items)
