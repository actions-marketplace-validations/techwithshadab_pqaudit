"""Versions of cryptography libraries inside programs. Every program here is made up of the few bytes that matter."""

from __future__ import annotations

import json
from pathlib import Path
import struct
import time
import zlib

import pytest

from pqaudit.binaries import FoundLibrary, is_binary, read_binary, scan_binary
from pqaudit.filescan import scan_path, why_not_read
from pqaudit.libversions import LIBRARIES, judge
from pqaudit.risk import build_remediation_plan, compute_readiness_assessment

ELF = b"\x7fELF\x02\x01\x01" + bytes(57)


def go_program(
    version: str, build: str = "", code: bytes = b"crypto/tls.(*Conn).Handshake", old: bool = False
) -> bytes:
    """Lay out what the Go linker writes: a header on a 16-byte boundary, then toolchain and modules."""
    head = ELF + b"\xff Go buildinf:" + b"\x08"
    if old:  # before Go 1.18 there were pointers here
        return head + b"\x00" + bytes(16) + code + b"\0" + version.encode() + b"\0"

    def text(value: bytes) -> bytes:
        size, out = len(value), b""
        while size >= 0x80:
            out, size = out + bytes([size & 0x7F | 0x80]), size >> 7
        return out + bytes([size]) + value

    return (
        head
        + b"\x02"
        + bytes(16)
        + text(version.encode())
        + text(b"0123456789abcdef" + b"path\texample.com/app\n" + build.encode() + b"\n0123456789abcdef")
        + code
    )


def rust_program(packages: list[dict[str, str]]) -> bytes:
    """An ELF file with the section that `cargo auditable` adds."""
    listed = zlib.compress(json.dumps({"packages": packages}).encode())
    names = b"\0.dep-v0\0.shstrtab\0"
    start = 64
    table = start + len(listed) + len(names)

    def section(name: int, offset: int, size: int) -> bytes:
        return struct.pack("<IIQQQQIIQQ", name, 1, 0, 0, offset, size, 0, 0, 1, 0)

    head = bytearray(ELF)
    head[40:48] = struct.pack("<Q", table)
    head[58:64] = struct.pack("<HHH", 64, 3, 2)
    sections = section(0, 0, 0) + section(1, start, len(listed)) + section(9, start + len(listed), len(names))
    return bytes(head) + listed + names + sections


OPENSSL_DIR = b'\0OPENSSLDIR: "/usr/lib/ssl"\0'
LABELLED: list[tuple[str, bytes, list[tuple[str, str]]]] = [
    ("OpenSSL library", ELF + b"\0OpenSSL 3.0.13 30 Jan 2024\0" + OPENSSL_DIR, [("OpenSSL", "3.0.13")]),
    ("OpenSSL with a letter", ELF + b"\0OpenSSL 1.1.1w  11 Sep 2023\0" + OPENSSL_DIR, [("OpenSSL", "1.1.1w")]),
    ("OpenSSL on Fedora", ELF + b"\0OpenSSL 3.5.4 30 Sep 2025\0" + OPENSSL_DIR, [("OpenSSL", "3.5.4")]),
    ("program built against OpenSSL", ELF + b"\0built with OpenSSL 3.0.13 30 Jan 2024\0", []),
    ("program that needs a newer OpenSSL", ELF + b"\0OpenSSL 3.5 or newer is needed\0" + OPENSSL_DIR, []),
    ("LibreSSL", ELF + b"\0LibreSSL 4.1.0\0", [("LibreSSL", "4.1.0")]),
    ("GnuTLS", ELF + b"\0Enabled GnuTLS 3.8.3 logging...\0", [("GnuTLS", "3.8.3")]),
    ("Mbed TLS", ELF + b"\0Mbed TLS 3.6.2\0", [("Mbed TLS", "3.6.2")]),
    ("AWS-LC", ELF + b"\0AWS-LC 1.40.0\0", [("AWS-LC", "1.40.0")]),
    ("OpenSSH", ELF + b"\0OpenSSH_9.6p1 Ubuntu-3ubuntu13\0", [("OpenSSH", "9.6")]),
    ("OpenSSH named in a list of bugs", ELF + b"\0OpenSSH_7.4*\0OpenSSH_6.6.1*\0", []),
    ("Go", go_program("go1.24.1"), [("Go crypto/tls", "1.24.1")]),
    ("Go before 1.18", go_program("go1.16.3", old=True), [("Go crypto/tls", "1.16.3")]),
    ("Go without TLS", go_program("go1.24.1", code=b"fmt.Println"), []),
    ("Go with a vendor suffix", go_program("go1.23.4 X:boringcrypto"), [("Go crypto/tls", "1.23.4")]),
    (
        "Go with SSH",
        go_program("go1.24.1", "dep\tgolang.org/x/crypto\tv0.36.0\th1:abc=", b"golang.org/x/crypto/ssh.(*handshakeTransport).kex"),
        [("Go x/crypto/ssh", "0.36.0")],
    ),
    (
        "Go that has x/crypto but no SSH",
        go_program("go1.24.1", "dep\tgolang.org/x/crypto\tv0.36.0\th1:abc=", b"golang.org/x/crypto/argon2.IDKey"),
        [],
    ),
    ("Rust by cargo auditable", rust_program([{"name": "rustls", "version": "0.23.27"}, {"name": "aws-lc-rs", "version": "1.13.0"}]), [("rustls", "0.23.27")]),
    ("Rust crate only used to build", rust_program([{"name": "rustls", "version": "0.23.27", "kind": "build"}]), []),
    ("Rust by source paths", ELF + b"/root/.cargo/registry/src/index.crates.io-1/rustls-0.21.7/src/conn.rs\0", [("rustls", "0.21.7")]),
    ("rustls-webpki is another crate", ELF + b"/registry/src/index/rustls-webpki-0.103.1/src/lib.rs\0", []),
    ("nothing", ELF + b"\0hello world\0" * 20, []),
]  # fmt: skip


@pytest.mark.parametrize(
    ("data", "expected"), [case[1:] for case in LABELLED], ids=[case[0] for case in LABELLED]
)
def test_labelled_programs(data: bytes, expected: list[tuple[str, str]]) -> None:
    assert [(found.name, found.version) for found in read_binary(data)] == expected


@pytest.mark.parametrize(
    ("name", "version", "ready", "words"),
    [
        ("OpenSSL", "3.4.1", False, "came with 3.5"),
        ("OpenSSL", "1.1.1w", False, "came with 3.5"),
        ("OpenSSL", "3.5.4", True, "CVE-2026-2673"),
        ("OpenSSL", "3.5.6", True, "by default"),
        ("OpenSSL", "3.6.1", True, "CVE-2026-2673"),
        ("OpenSSL", "4.0.0", True, "by default"),
        ("LibreSSL", "4.2.1", False, "came with 4.3"),
        ("LibreSSL", "4.3.0", False, "only from 4.4"),
        ("GnuTLS", "3.8.7", False, "came with 3.8.8"),
        ("GnuTLS", "3.8.9", False, "only in builds with"),
        ("Mbed TLS", "3.6.2", False, "no release"),
        ("AWS-LC", "1.40.0", False, "only from 1.68"),
        ("Go crypto/tls", "1.22.2", False, "came with 1.24"),
        ("Go crypto/tls", "1.23.4", False, "withdrawn Kyber"),
        ("Go crypto/tls", "1.24", True, "by default"),
        ("Go x/crypto/ssh", "0.38.0", False, "came with 0.39"),
        ("Go x/crypto/ssh", "0.41.0", False, "only from 0.42"),
        ("Go x/crypto/ssh", "0.42.0", True, "by default"),
        ("rustls", "0.21.7", False, "came with 0.23.22"),
        ("rustls", "0.23.25", False, "only from 0.23.27"),
        ("rustls", "0.23.27", True, "by default"),
        ("OpenSSH", "8.9", False, "came with 9.9"),
        ("OpenSSH", "9.6", True, "not a NIST standard"),
        ("OpenSSH", "9.9", False, "only from 10.0"),
        ("OpenSSH", "10.0", True, "by default"),
        ("Java", "1.8.0_392", False, "came with 27"),
        ("Java", "21.0.5", False, "Oracle"),
        ("Java", "27", True, "by default"),
        ("Bouncy Castle", "1.78.1", False, "came with 1.79"),
        ("Bouncy Castle", "1.80", True, "only where a program asks"),
    ],
)
def test_what_a_version_can_do(name: str, version: str, ready: bool, words: str) -> None:
    says = judge(name, version)
    assert says is not None
    assert says.ready is ready
    assert words in says.says
    assert says.says.startswith(f"{name} {version} ")


def test_settings_of_the_build_count() -> None:
    kept_off = read_binary(
        go_program("go1.27.4", "build\tDefaultGODEBUG=http2client=0,tlsmlkem=0,x509sha1=1")
    )
    assert "keeps it off" in kept_off[0].setting
    assert read_binary(go_program("go1.27.4", "build\tDefaultGODEBUG=tlsmlkem=1"))[0].setting == ""
    ring = read_binary(
        rust_program([{"name": "rustls", "version": "0.23.27"}, {"name": "ring", "version": "0.17.8"}])
    )
    assert ring == [FoundLibrary("rustls", "0.23.27", "this program uses it with ring, which has no ML-KEM")]
    (item,) = scan_binary(go_program("go1.27.4", "build\tDefaultGODEBUG=tlsmlkem=0"), "app")
    assert item.primitive == "ecdh"


def test_first_bytes_tell_a_program_from_other_files() -> None:
    assert is_binary(ELF[:16])
    assert is_binary(b"MZ\x90\0")
    assert is_binary(b"\xcf\xfa\xed\xfe\x0c\0\0\x01")
    assert is_binary(b"\xca\xfe\xba\xbe\0\0\0\x02\x01\0\0\x07")  # a Mach-O file for two processors
    assert not is_binary(b"\xca\xfe\xba\xbe\0\0\0\x41\0\x10")  # a Java class
    assert not is_binary(b"#!/bin/sh\n")
    assert not is_binary(b"")


def test_folder_scan_reads_programs(tmp_path: Path) -> None:
    (tmp_path / "app").write_bytes(go_program("go1.22.2"))
    (tmp_path / "libcrypto.so.3").write_bytes(ELF + b"\0OpenSSL 3.0.13 30 Jan 2024\0" + OPENSSL_DIR)
    (tmp_path / "libcrypto.dylib").write_bytes(
        b"\xcf\xfa\xed\xfe" + bytes(80) + b"\0OpenSSL 3.5.6 7 Apr 2026\0" + OPENSSL_DIR
    )
    (tmp_path / "notes").write_text("OpenSSL 1.1.1w  11 Sep 2023 OPENSSLDIR: x")
    found = {(item.location, item.primitive) for item in scan_path(tmp_path)}
    assert found == {("app", "ecdh"), ("libcrypto.so.3", "ecdh"), ("libcrypto.dylib", "x25519mlkem768")}
    assert {item.source for item in scan_path(tmp_path / "app")} == {"binary"}
    assert why_not_read(tmp_path / "app") is None
    assert why_not_read(tmp_path / "notes") is not None


def test_a_library_alone_gives_no_credit_for_adoption() -> None:
    """A new OpenSSL in an image is good news, but nothing shows that a server uses it."""
    items = scan_binary(ELF + b"\0OpenSSL 3.5.6 7 Apr 2026\0" + OPENSSL_DIR, "lib/libcrypto.so.3")
    plan = build_remediation_plan(items)
    assert plan[0].priority.name == "OK"
    result = compute_readiness_assessment(plan)
    assert all(step.delta <= 0 for step in result.waterfall if step.label != "Base score")
    assert result.maturity.level == "L2"


@pytest.mark.parametrize("piece", [b"OpenSSL ", b"rustls-0.", b"\xff Go buildinf:", b"OpenSSH_", b"bed TLS "])
def test_files_made_to_be_slow_are_read_quickly(piece: bytes) -> None:
    data = ELF + piece * (8_000_000 // len(piece))
    start = time.perf_counter()
    read_binary(data)
    assert time.perf_counter() - start < 3


def test_damaged_programs_do_not_stop_a_scan() -> None:
    whole = rust_program([{"name": "rustls", "version": "0.23.27"}])
    for data in (whole, go_program("go1.24.1", "dep\tx\tv1")):
        for cut in range(0, len(data), 7):
            read_binary(data[:cut])
            read_binary(data[:cut] + b"\xff" * 16 + data[cut + 16 :])


def test_every_library_in_the_table_is_consistent() -> None:
    for name, library in LIBRARIES.items():
        assert name == library.name
        if library.available and library.default:
            assert library.available <= library.default
