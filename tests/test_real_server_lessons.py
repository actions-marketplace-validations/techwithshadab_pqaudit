"""What running fixes on real servers taught: Envoy styles, PostgreSQL versions, own OpenSSL, databases."""

from __future__ import annotations

import json
import os
from pathlib import Path
import socket
import struct
import threading
import time

import pytest

from pqaudit import servertest, tls
from pqaudit.cloudscan import scan_cloud_text
from pqaudit.envoytls import read_contexts
from pqaudit.iacfix import manual_steps
from pqaudit.remediate import generate_config_patch
from pqaudit.safeapply import _no_hybrid_yet

TYPE = '"@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext\n'
CURVES = "[X25519MLKEM768, X25519, P-256, P-384]"


def fixed(text: str, name: str = "envoy.yaml") -> str:
    patch = generate_config_patch(text, name)
    return patch.patched_text if patch else text


@pytest.mark.parametrize(
    ("before", "after"),
    [
        # A second, unquoted key next to a quoted one would change nothing: Envoy keeps the last.
        (
            '  tls_params:\n    "ecdh_curves": ["P-256"]\n',
            '  tls_params:\n    "ecdh_curves": ["X25519MLKEM768", "P-256"]\n',
        ),
        (
            '  tls_params: { tls_minimum_protocol_version: TLSv1_1, ecdh_curves: ["X25519"] }\n',
            '  tls_params: { tls_minimum_protocol_version: TLSv1_2, ecdh_curves: ["X25519MLKEM768", "X25519"] }\n',
        ),
        ("  tls_params: {}\n", f"  tls_params: {{ecdh_curves: {CURVES}}}\n"),
        (
            "  'tls_params': {tls_maximum_protocol_version: TLSv1_2}  # old: {ecdh_curves: [X25519]}\n",
            '  \'tls_params\': {"ecdh_curves": ["X25519MLKEM768", "X25519", "P-256", "P-384"], '
            "tls_maximum_protocol_version: TLSv1_3}  # old: {ecdh_curves: [X25519]}\n",
        ),
        (
            "  # tls_params: {}\n  tls_certificates: []\n",
            f"  # tls_params: {{}}\n  tls_params:\n    ecdh_curves: {CURVES}\n  tls_certificates: []\n",
        ),
    ],
)
def test_envoy_styles(before, after):
    head = TYPE + "common_tls_context:\n"
    result = fixed(head + before)
    if "# tls_params" in before:  # where among the keys the new one goes does not matter
        assert sorted(result.splitlines()) == sorted((head + after).splitlines())
    else:
        assert result == head + after
    assert fixed(result) == result


def test_envoy_context_in_braces_and_in_json():
    text = TYPE + "common_tls_context: { alpn_protocols: [h2] }\n"
    assert (
        fixed(text)
        == TYPE + f"common_tls_context: {{ tls_params: {{ecdh_curves: {CURVES}}}, alpn_protocols: [h2] }}\n"
    )
    for params in (
        {},
        {"tls_params": {}},
        {"tls_params": {"ecdh_curves": ["P-256"], "tls_minimum_protocol_version": "TLSv1_0"}},
    ):
        kind = "type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext"
        config = {"@type": kind, "common_tls_context": {"alpn_protocols": ["h2"], **params}}
        for indent in (None, 2):
            after = json.loads(fixed(json.dumps(config, indent=indent), "envoy.json"))["common_tls_context"][
                "tls_params"
            ]
            assert after["ecdh_curves"][0] == "X25519MLKEM768" and "P-256" in after["ecdh_curves"]
            assert after.get("tls_minimum_protocol_version") in (None, "TLSv1_2")


def found(settings: str) -> list[tuple[str, str]]:
    text = TYPE + "common_tls_context:\n  tls_params:\n" + settings
    items = scan_cloud_text(Path("envoy.yaml"), text, "envoy.yaml")
    return [(i.primitive, i.location) for i in items]


def test_envoy_settings_are_read():
    assert found("    tls_minimum_protocol_version: TLSv1_1\n    ecdh_curves: [P-256]\n") == [
        ("sha-1", "envoy.yaml:4"), ("ecdh", "envoy.yaml:5"),
    ]  # fmt: skip
    assert found("    ecdh_curves: [X25519MLKEM768]\n    tls_maximum_protocol_version: TLSv1_2\n") == [
        ("ecdh", "envoy.yaml:5")
    ]
    assert found("    compliance_policies: [FIPS_202205]\n") == [("ecdh", "envoy.yaml:4")]
    assert found("    compliance_policies: [CNSA2_202603]\n") == [("ml-kem-1024", "envoy.yaml:4")]
    assert ("rsa", "envoy.yaml:4") in found(
        "    cipher_suites:\n    - AES128-SHA\n    ecdh_curves: [X25519MLKEM768]\n"
    )


def test_many_silent_envoy_contexts_are_one_finding():
    items = scan_cloud_text(Path("e.yaml"), TYPE + "a:\n- common_tls_context:\n    x: 1\n" * 30, "e.yaml")
    assert len(items) == 1 and "29 more" in items[0].detail


def test_a_fips_policy_is_a_decision_and_not_a_patch():
    text = TYPE + "common_tls_context:\n  tls_params:\n    compliance_policies: [FIPS_202205]\n"
    assert fixed(text) == text
    assert [s.location for s in manual_steps("envoy.yaml", text, "envoy.yaml")] == ["envoy.yaml:4"]


@pytest.mark.parametrize(
    "piece", ["common_tls_context: {", "common_tls_context:\n", "[{", "tls_params: {}\n", "'", "- - ", "#\n"]
)
def test_time_to_read_envoy_grows_with_the_file(piece):
    text = TYPE + "common_tls_context:\n  tls_params:\n" + piece * (300_000 // len(piece))
    started = time.perf_counter()
    read_contexts(text)
    assert time.perf_counter() - started < 6


# -- PostgreSQL ---------------------------------------------------------------------------------


def test_the_postgres_that_owns_the_data_folder_is_asked(tmp_path, monkeypatch):
    """Version 16 refuses settings that 18 has, so asking it about an 18 file says nothing."""
    for version in ("16", "18"):
        folder = tmp_path / f"pg{version}" / "bin"
        folder.mkdir(parents=True)
        program = folder / "postgres"
        program.write_text(f'#!/bin/sh\necho "postgres (PostgreSQL) {version}.1"\n')
        program.chmod(0o755)
    data = tmp_path / "data"
    data.mkdir()
    config = data / "postgresql.conf"
    monkeypatch.setenv("PATH", str(tmp_path / "pg16" / "bin"))
    monkeypatch.setattr(servertest, "_SYSTEM_BIN", ())
    monkeypatch.setattr(servertest, "_POSTGRES_FOLDERS", (f"{str(tmp_path)[1:]}/pg*/bin",))
    assert "pg16" in (servertest.program_for("postgresql", config) or "")
    (data / "PG_VERSION").write_text("18\n")
    assert "pg18" in (servertest.program_for("postgresql", config) or "")
    (data / "PG_VERSION").write_text("17\n")
    assert servertest.program_for("postgresql", config) is None
    assert "PostgreSQL 17 is not installed" in servertest.config_test("postgresql", config, "").reason


@pytest.mark.parametrize(
    ("before", "after"),
    [
        ("ssl_min_protocol_version = 'TLSv1.1'", "ssl_min_protocol_version = 'TLSv1.2'"),  # and not 1.3
        ("ssl_max_protocol_version = 'TLSv1.2'", "ssl_max_protocol_version = 'TLSv1.3'"),
        ("ssl_ecdh_curve = 'X25519:prime256v1'", "ssl_ecdh_curve = 'X25519MLKEM768:X25519:prime256v1'"),
        ("ssl_ecdh_curve = 'prime256v1'", "ssl_ecdh_curve = 'prime256v1'"),  # one curve: older than 18
    ],
)
def test_postgres_settings(before, after):
    assert fixed(f"ssl = on\n{before}\n", "postgresql.conf") == f"ssl = on\n{after}\n"


@pytest.mark.parametrize(
    ("kind", "text", "software", "says"),
    [
        ("postgresql", "ssl = on", "PostgreSQL 16.4", "came with PostgreSQL 18"),
        ("postgresql", "ssl = on", "PostgreSQL 18.1", "list X25519MLKEM768"),
        ("postgresql", "ssl_groups = 'X25519MLKEM768'", "PostgreSQL 18.1", ""),
        ("caddy", "protocols tls1.2 tls1.3", "Caddy 2.9.1", "Caddy 2.10"),
        ("caddy", "protocols tls1.2 tls1.3", "Caddy 2.10.0", ""),
        ("caddy", "protocols tls1.2 tls1.3", "", ""),
        ("nginx", "", "nginx 1.18.0", ""),
    ],
)
def test_a_change_that_leaves_no_hybrid_says_so(kind, text, software, says):
    answer = _no_hybrid_yet(kind, text, software)
    assert (says in answer) if says else not answer


# -- which OpenSSL a program uses ---------------------------------------------------------------


def macho(*libraries: str) -> bytes:
    commands = b""
    for name in libraries:
        body = name.encode() + b"\0"
        body += b"\0" * (-len(body) % 8)
        commands += struct.pack("<IIIIII", 0xC, 24 + len(body), 24, 0, 0, 0) + body
    commands += struct.pack("<II", 0x2, 8)
    return (
        b"\xcf\xfa\xed\xfe"
        + struct.pack("<IIIIIII", 0, 0, 2, len(libraries) + 1, len(commands), 0, 0)
        + commands
    )


def test_libraries_of_a_macos_program():
    names = ["/opt/homebrew/opt/openssl@3/lib/libssl.3.dylib", "/usr/lib/libSystem.B.dylib"]
    thin = macho(*names)
    assert servertest.macho_libraries(thin) == names
    fat = b"\xca\xfe\xba\xbe" + struct.pack(">IIIIII", 1, 0, 0, 64, len(thin), 0)
    assert servertest.macho_libraries(fat.ljust(64, b"\0") + thin) == names
    for broken in (b"", thin[:40], b"\xcf\xfa\xed\xfe" + b"\xff" * 60, b"\x7fELF" + b"\0" * 60, fat[:20]):
        assert servertest.macho_libraries(broken) == []


def test_macos_libraries_are_found_beside_the_program(tmp_path, monkeypatch):
    program = tmp_path / "nginx"
    program.write_bytes(macho("@loader_path/lib/libssl.3.dylib", "@loader_path/lib/libcrypto.3.dylib"))
    monkeypatch.setattr(servertest.sys, "platform", "darwin")
    asked: list[list[str]] = []
    monkeypatch.setattr(servertest, "_run", lambda command: asked.append(list(command)) or (0, "yes\n"))
    assert servertest.library_knows_group(str(program)) is True
    folder = os.path.realpath(tmp_path)
    assert asked[0][-3:] == [
        f"{folder}/lib/libssl.3.dylib",
        "X25519MLKEM768",
        f"{folder}/lib/libcrypto.3.dylib",
    ]


# -- databases and directories, which start in the clear ----------------------------------------


def one_answer(greeting: bytes, asked: bytes, answer: bytes) -> tuple[int, list[bytes]]:
    """A server that greets, reads the request for TLS, answers, and then keeps what comes."""
    got: list[bytes] = []
    listener = socket.create_server(("127.0.0.1", 0))

    def serve() -> None:
        while True:
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            with conn:
                conn.settimeout(2)
                try:
                    conn.sendall(greeting)
                    got.append(conn.recv(len(asked)))
                    conn.sendall(answer)
                    got.append(conn.recv(5))
                except OSError:
                    continue

    threading.Thread(target=serve, daemon=True).start()
    return listener.getsockname()[1], got


MYSQL = b"\x0a8.0.1\0" + b"\1\0\0\0" + b"saltsalt" + b"\0"
MYSQL_ASKS = bytes([32, 0, 0, 1])


@pytest.mark.parametrize(
    ("scheme", "greeting", "asks", "answer"),
    [
        ("postgres", b"", struct.pack("!II", 8, 80877103), b"S"),
        ("mysql", (len(MYSQL) + 2).to_bytes(3, "little") + b"\0" + MYSQL + b"\xff\xff", MYSQL_ASKS, b""),
        (
            "ldap",
            b"",
            b"\x30\x1d\x02\x01\x01\x77",
            b"\x30\x0c\x02\x01\x01\x78\x07\x0a\x01\x00\x04\x00\x04\x00",
        ),
    ],
)
def test_asks_for_tls_before_the_handshake(scheme, greeting, asks, answer):
    port, got = one_answer(greeting, asks if scheme != "ldap" else b"x" * 31, answer)
    host, parsed, mode = tls.parse_endpoint_target(f"{scheme}://127.0.0.1:{port}")
    probe = tls.probe_key_exchange(host, parsed, timeout=1.0, starttls=mode)
    assert got[0].startswith(asks)
    if scheme != "mysql":  # its request is longer than the four bytes looked at here
        assert got[1][:3] == b"\x16\x03\x01"
    assert probe.reachable


@pytest.mark.parametrize(
    ("scheme", "greeting", "answer", "says"),
    [
        ("postgres", b"", b"N", "turned off on this PostgreSQL"),
        (
            "mysql",
            (len(MYSQL) + 2).to_bytes(3, "little") + b"\0" + MYSQL + b"\xff\xf7",
            b"",
            "turned off on this MySQL",
        ),
        ("mysql", b"\x18\0\0\0\xff\x6a\x04#08004Too many clients", b"", "refused the connection"),
        ("ldap", b"", b"\x30\x0c\x02\x01\x01\x78\x07\x0a\x01\x02\x04\x00\x04\x00", "StartTLS rejected"),
    ],
)
def test_a_server_without_tls_is_not_called_classical(scheme, greeting, answer, says):
    port, _ = one_answer(greeting, b"x" * 8, answer)
    probe = tls.probe_tls_endpoint("127.0.0.1", port, timeout=1.0, starttls=scheme)
    assert says in (probe.error or "")


def test_known_ports_need_no_scheme():
    assert [tls.parse_endpoint_target(f"db:{port}")[2] for port in (5432, 3306, 389, 636)] == [
        "postgres",
        "mysql",
        "ldap",
        None,
    ]


@pytest.mark.parametrize(
    ("suites", "says"),
    [
        ("AES128-SHA", "RSA key exchange in `AES128-SHA`"),
        (
            "ECDHE-RSA-AES128-GCM-SHA256:AES256-GCM-SHA384",
            "RSA key exchange in `AES256-GCM-SHA384`",
        ),  # the worse one wins
        ("ECDHE-RSA-AES128-SHA:!AES128-SHA", "RSA authentication in `ECDHE-RSA-AES128-SHA`"),
        ("AES256:HIGH", None),  # a keyword for many suites
    ],
)
def test_rsa_key_exchange_in_openssl_names(suites, says):
    from pqaudit.algnames import parse_cipher_list

    assert dict(parse_cipher_list(suites)).get("rsa") == says
