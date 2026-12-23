"""Find the cryptography libraries inside a compiled program or library, and their versions.

Three kinds of evidence are used, none of which needs the program to run:

- the version text a C library carries, such as `OpenSSL 3.0.13 30 Jan 2024`. A program that was
  only built against OpenSSL carries that text too, so it counts only next to `OPENSSLDIR`, which
  is part of the library itself
- the build information in every Go program: toolchain, modules and GODEBUG settings
- in Rust programs, the list `cargo auditable` leaves, or else the paths of the crates' sources
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass
import json
import re
import struct
from typing import Protocol
import zlib

from .inventory import DiscoveryItem, make_discovery
from .libversions import judge

__all__ = ["FoundLibrary", "describe_library", "is_binary", "read_binary", "scan_binary"]


class Bytes(Protocol):
    """What `bytes` and `mmap` have in common."""

    def find(self, sub: bytes, start: int = ..., end: int = ...) -> int: ...
    def __getitem__(self, index: slice) -> bytes: ...
    def __len__(self) -> int: ...


@dataclass(frozen=True)
class FoundLibrary:
    name: str  # a key of `libversions.LIBRARIES`
    version: str
    setting: str = ""


_MAGIC = (
    b"\x7fELF", b"MZ", b"!<arch>\n",
    b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf",
)  # fmt: skip


def is_binary(start: bytes) -> bool:
    """True for the first bytes of an ELF, Mach-O or Windows program, or of a static library."""
    if start[:4] == b"\xca\xfe\xba\xbe" and int.from_bytes(start[4:8].ljust(4, b"\xff"), "big") > 20:
        return False  # a Java class file starts the same way, with its version next
    return start.startswith(_MAGIC)


_TEXTS: tuple[tuple[bytes, re.Pattern[bytes], str], ...] = (
    (
        b"OpenSSL ",
        re.compile(
            rb"OpenSSL (\d+\.\d+\.\d+[a-z]{0,2}(?:[-+][\w.]{1,20})?) {1,2}\d{1,2} [A-Z][a-z]{2} \d{4}"
        ),
        "OpenSSL",
    ),
    (b"LibreSSL ", re.compile(rb"LibreSSL (\d+\.\d+\.\d+)\0"), "LibreSSL"),
    (b"AWS-LC ", re.compile(rb"AWS-LC (?:FIPS )?(\d+\.\d+\.\d+)\0"), "AWS-LC"),
    (b"Enabled GnuTLS ", re.compile(rb"Enabled GnuTLS (\d+\.\d+\.\d+)"), "GnuTLS"),
    (b"bed TLS ", re.compile(rb"bed TLS (\d+\.\d+\.\d+)\0"), "Mbed TLS"),
    (b"OpenSSH_", re.compile(rb"OpenSSH_(\d+\.\d+)p\d"), "OpenSSH"),
)
_MAX_LOOKS = 2000


def _find_texts(data: Bytes) -> Iterator[FoundLibrary]:
    for start, pattern, name in _TEXTS:
        at = data.find(start)
        for _ in range(_MAX_LOOKS):
            if at < 0:
                break
            match = pattern.match(data[at : at + 100])
            if match:
                if name != "OpenSSL" or data.find(b"OPENSSLDIR: ") >= 0:
                    yield FoundLibrary(name, match[1].decode("ascii"))
                break
            at = data.find(start, at + 1)


# -- Go ----------------------------------------------------------------------------------------

_GO_MAGIC = b"\xff Go buildinf:"


def _go_string(data: Bytes, at: int) -> tuple[bytes, int]:
    size = shift = 0
    for _ in range(5):
        byte = data[at : at + 1]
        if not byte:
            return b"", at
        at += 1
        size |= (byte[0] & 0x7F) << shift
        shift += 7
        if byte[0] < 0x80:
            break
    size = min(size, 4_000_000)
    return data[at : at + size], at + size


def _find_go(data: Bytes) -> Iterator[FoundLibrary]:
    at = data.find(_GO_MAGIC)
    while at >= 0 and at % 16:
        at = data.find(_GO_MAGIC, at + 1)
    if at < 0:
        return
    if (
        data[at + 15 : at + 16] and data[at + 15 : at + 16][0] & 2
    ):  # Go 1.18 and newer keep the text right here
        toolchain, after = _go_string(data, at + 32)
        modules = _go_string(data, after)[0].decode("utf-8", "replace")
        version = re.match(r"go(\d+\.\d+(?:\.\d+)?)", toolchain.decode("ascii", "replace"))
    else:
        modules = ""
        place = data.find(b"go1.")
        version = (
            re.match(r"go(1\.\d+(?:\.\d+)?)", data[place : place + 12].decode("ascii", "replace"))
            if place >= 0
            else None
        )
    if version and data.find(b"crypto/tls.(*Conn)") >= 0:
        debug = re.search(r"(?m)^build\tDefaultGODEBUG=(.*)$", modules)
        off = debug is not None and "tlsmlkem=0" in debug[1].split(",")
        # A module that says `go 1.23` keeps the behaviour of 1.23 under a newer toolchain.
        yield FoundLibrary(
            "Go crypto/tls",
            version[1],
            (
                "a GODEBUG default, set by an older version in go.mod or by the program, keeps it off"
                if off
                else ""
            ),
        )
    ssh = re.search(r"(?m)^dep\tgolang\.org/x/crypto\tv(\d+\.\d+\.\d+)", modules)
    if ssh and data.find(b"golang.org/x/crypto/ssh.(*handshakeTransport)") >= 0:
        yield FoundLibrary("Go x/crypto/ssh", ssh[1])


# -- Rust --------------------------------------------------------------------------------------

_CRATE_RE = re.compile(rb"[/\\](rustls|ring|aws-lc-rs)-(\d+\.\d+\.\d+)[/\\]src")


def _elf_section(data: Bytes, wanted: bytes) -> bytes:
    """Return one section of a 64-bit little-endian ELF file, which is what `cargo auditable` writes most."""
    if data[:6] != b"\x7fELF\x02\x01":
        return b""
    table = int.from_bytes(data[40:48], "little")
    size, count, names = struct.unpack("<HHH", data[58:64])
    if size != 64 or not count or names >= count:
        return b""

    def section(number: int) -> tuple[int, int, int]:
        head = data[table + 64 * number : table + 64 * number + 64]
        if len(head) < 64:
            return 0, 0, 0
        return int.from_bytes(head[:4], "little"), *struct.unpack("<QQ", head[24:40])

    _, start, length = section(names)
    text = data[start : start + min(length, 1_000_000)]
    for number in range(count):
        name, offset, length = section(number)
        if text[name : name + len(wanted) + 1] == wanted + b"\0":
            return data[offset : offset + min(length, 4_000_000)]
    return b""


def _find_rust(data: Bytes) -> Iterator[FoundLibrary]:
    crates: dict[str, str] = {}
    listed = _elf_section(data, b".dep-v0")
    if listed:
        try:
            text = zlib.decompressobj().decompress(listed, 8_000_000)
            for package in json.loads(text)["packages"]:
                if package.get("kind", "runtime") == "runtime":
                    crates.setdefault(str(package["name"]), str(package["version"]))
        except (zlib.error, ValueError, KeyError, TypeError, AttributeError):
            pass
    for start in (b"rustls-0.", b"ring-0.", b"aws-lc-rs-1."):
        at = data.find(start)
        for _ in range(_MAX_LOOKS):
            if at < 1:
                break
            match = _CRATE_RE.match(data[at - 1 : at + 60])
            if match:
                crates.setdefault(match[1].decode("ascii"), match[2].decode("ascii"))
                break
            at = data.find(start, at + 1)
    if "rustls" in crates:
        only_ring = "ring" in crates and "aws-lc-rs" not in crates
        yield FoundLibrary(
            "rustls",
            crates["rustls"],
            "this program uses it with ring, which has no ML-KEM" if only_ring else "",
        )


# -- together ----------------------------------------------------------------------------------


def read_binary(data: Bytes) -> list[FoundLibrary]:
    """List the libraries in a program. Reading time grows with the size of the file."""
    if len(data) < 64:
        return []
    found = [*_find_texts(data), *_find_go(data), *_find_rust(data)]
    if any(f.name == "AWS-LC" for f in found) and any(f.name == "rustls" for f in found):
        found = [
            f for f in found if f.name != "AWS-LC"
        ]  # rustls does the TLS there, and AWS-LC the arithmetic
    return found


def describe_library(library: FoundLibrary, location: str, also: int = 0) -> DiscoveryItem | None:
    """Turn a library into a finding. `also` says in how many more files the same one is."""
    says = judge(library.name, library.version, library.setting)
    if says is None:
        return None
    more = f" (also in {also} more file{'s' if also > 1 else ''})" if also else ""
    return make_discovery(
        source="binary", location=location, primitive=says.primitive, detail=says.says + more,
        confidence="medium" if says.ready else "low",
    )  # fmt: skip


def scan_binary(data: Bytes, location: str) -> list[DiscoveryItem]:
    return [item for library in read_binary(data) if (item := describe_library(library, location))]
