"""Unit tests for v1.8.0 Milestone C: fleet targets, CT discovery, PCAP/PCAPNG, and compliance policies."""

from __future__ import annotations

import json
import socket
import struct
from pathlib import Path
from unittest.mock import patch

import pytest

import pqaudit
from pqaudit.classify import classify
from pqaudit.cli import main
from pqaudit.config import load_config
from pqaudit.fleet import extract_ct_hostnames, load_targets_file, parse_targets_text
from pqaudit.mcp import handle_mcp_request
from pqaudit.pcap import audit_pcap_file, parse_pcap_bytes, scan_pcap_file
from pqaudit.policy import (
    COMPLIANCE_POLICIES,
    CustomPolicyRules,
    evaluate_policy,
    list_policies,
    resolve_policy_id,
)
from pqaudit.tls import build_tls13_client_hello


# ---------------------------------------------------------------------------
# Synthetic packet builders (zero external deps) for PCAP & PCAPNG tests
# ---------------------------------------------------------------------------


def _eth_ipv4_tcp(src_ip: str, src_port: int, dst_ip: str, dst_port: int, payload: bytes) -> bytes:
    eth = b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\x08\x00"
    tcp = struct.pack("!HHIIBBHHH", src_port, dst_port, 1, 1, 0x50, 0x18, 65535, 0, 0) + payload
    total_len = 20 + len(tcp)
    ip = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        1,
        0,
        64,
        6,
        0,
        socket.inet_aton(src_ip),
        socket.inet_aton(dst_ip),
    )
    return eth + ip + tcp


def _wrap_pcap(frames: list[bytes], link_type: int = 1) -> bytes:
    out = bytearray(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, link_type))
    for i, frame in enumerate(frames):
        out.extend(struct.pack("<IIII", 1700000000 + i, 0, len(frame), len(frame)))
        out.extend(frame)
    return bytes(out)


def _wrap_pcapng(frames: list[bytes], link_type: int = 1) -> bytes:
    out = bytearray()
    # Section Header Block (28 bytes)
    out.extend(struct.pack("<IIIHHqI", 0x0A0D0D0A, 28, 0x1A2B3C4D, 1, 0, -1, 28))
    # Interface Description Block (20 bytes)
    out.extend(struct.pack("<IIHHII", 0x00000001, 20, link_type, 0, 65535, 20))
    # Enhanced Packet Blocks
    for i, frame in enumerate(frames):
        pad = (4 - (len(frame) % 4)) % 4
        block_len = 32 + len(frame) + pad
        out.extend(
            struct.pack(
                "<IIIIIII",
                0x00000006,
                block_len,
                0,
                0,
                i * 1000,
                len(frame),
                len(frame),
            )
        )
        out.extend(frame)
        out.extend(b"\x00" * pad)
        out.extend(struct.pack("<I", block_len))
    return bytes(out)


def _build_tls13_server_hello(cipher_suite: int, group_id: int) -> bytes:
    ext_sv = struct.pack("!HHH", 0x002B, 2, 0x0304)
    key_bytes = b"\xaa" * 32
    ext_ks = struct.pack("!HHHH", 0x0033, 4 + len(key_bytes), group_id, len(key_bytes)) + key_bytes
    exts = ext_sv + ext_ks
    body = (
        b"\x03\x03"
        + (b"\x11" * 32)
        + b"\x00"
        + struct.pack("!H", cipher_suite)
        + b"\x00"
        + struct.pack("!H", len(exts))
        + exts
    )
    hs = bytes([0x02]) + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x03" + struct.pack("!H", len(hs)) + hs


def _build_ssh_server_stream(kex_list: str, hostkey_list: str, cipher_list: str, mac_list: str) -> bytes:
    def _nl(val: str) -> bytes:
        b = val.encode("ascii")
        return struct.pack("!I", len(b)) + b

    payload = (
        bytes([20])
        + (b"\x00" * 16)
        + _nl(kex_list)
        + _nl(hostkey_list)
        + _nl(cipher_list)
        + _nl(cipher_list)
        + _nl(mac_list)
        + _nl(mac_list)
        + _nl("none")
        + _nl("none")
        + _nl("")
        + _nl("")
        + b"\x00\x00\x00\x00\x00"
    )
    pad_len = 8 - ((len(payload) + 5) % 8)
    if pad_len < 4:
        pad_len += 8
    pkt_len = 1 + len(payload) + pad_len
    pkt = struct.pack("!IB", pkt_len, pad_len) + payload + (b"\x00" * pad_len)
    return b"SSH-2.0-OpenSSH_9.9\r\n" + pkt


# ---------------------------------------------------------------------------
# 1. Bulk target files & CT discovery tests
# ---------------------------------------------------------------------------


def test_parse_targets_text_splits_tls_and_ssh_and_deduplicates():
    text = """
    # Production TLS & Mail endpoints
    example.com
    api.example.com:8443   # inline comment
    smtp://mail.example.com:587
    example.com

    # SSH fleet
    ssh://git.example.com:22
    ssh:bastion.example.com:2222
    ssh deploy.example.com
    ssh://git.example.com:22
    """
    parsed = parse_targets_text(text)
    assert parsed.tls_targets == ("example.com", "api.example.com:8443", "smtp://mail.example.com:587")
    assert parsed.ssh_targets == ("ssh://git.example.com:22", "bastion.example.com:2222", "deploy.example.com")
    assert parsed.total == 6


def test_load_targets_file_and_ct_extraction(tmp_path: Path):
    tf = tmp_path / "targets.txt"
    tf.write_text("web.example.org\nssh://jump.example.org:22\n", encoding="utf-8")
    loaded = load_targets_file(tf)
    assert loaded.tls_targets == ("web.example.org",)
    assert loaded.ssh_targets == ("ssh://jump.example.org:22",)

    ct_entries = [
        {"name_value": "*.api.example.org\nwww.example.org\nother-domain.net"},
        {"common_name": "example.org"},
        {"name_value": "admin@example.org\nwww.example.org"},
    ]
    hosts = extract_ct_hostnames(ct_entries, "example.org", max_hosts=10)
    assert hosts[0] == "example.org"
    assert "api.example.org" in hosts
    assert "www.example.org" in hosts
    assert "other-domain.net" not in hosts
    assert "admin@example.org" not in hosts


# ---------------------------------------------------------------------------
# 2. Pure-stdlib PCAP & PCAPNG analyzer tests
# ---------------------------------------------------------------------------


def test_pcap_parses_hybrid_pqc_tls13_and_classical_ssh():
    ch = build_tls13_client_hello("pqc.example.com", offer_hybrid_pqc=True)
    sh = _build_tls13_server_hello(0x1302, 0x11EC)  # TLS_AES_256_GCM_SHA384 + X25519MLKEM768
    ssh_bytes = _build_ssh_server_stream(
        "curve25519-sha256,diffie-hellman-group14-sha1",
        "ssh-ed25519,rsa-sha2-256",
        "aes256-gcm@openssh.com",
        "hmac-sha2-256",
    )

    frames = [
        _eth_ipv4_tcp("10.0.0.2", 54321, "93.184.216.34", 443, ch),
        _eth_ipv4_tcp("93.184.216.34", 443, "10.0.0.2", 54321, sh),
        _eth_ipv4_tcp("10.0.0.9", 22, "10.0.0.2", 55100, ssh_bytes),
    ]
    raw_pcap = _wrap_pcap(frames)
    res = parse_pcap_bytes(raw_pcap, location="sample.pcap")

    assert res.capture_format == "pcap"
    assert res.packet_count == 3
    assert len(res.tls_flows) == 1
    tf = res.tls_flows[0]
    assert tf.sni == "pqc.example.com"
    assert tf.tls_version == "TLSv1.3"
    assert tf.selected_group == "X25519MLKEM768"
    assert tf.hybrid_pqc_selected is True
    assert tf.cipher_suite == "TLS_AES_256_GCM_SHA384"

    assert len(res.ssh_flows) == 1
    sf = res.ssh_flows[0]
    assert sf.banner == "SSH-2.0-OpenSSH_9.9"
    assert sf.pq_kex_supported is False
    prims = {d.finding.primitive for d in res.discoveries}
    assert "Hybrid X25519MLKEM768" in prims
    assert "AES-256" in prims
    assert "SHA-1" in prims  # diffie-hellman-group14-sha1


def test_pcapng_and_cli_pcap_subcommand(tmp_path: Path, capsys):
    ch = build_tls13_client_hello("legacy.example.com", offer_hybrid_pqc=False)
    sh = _build_tls13_server_hello(0x1301, 0x001D)  # AES-128 + classical X25519
    ssh_pq = _build_ssh_server_stream(
        "mlkem768x25519-sha256,curve25519-sha256",
        "ssh-ed25519",
        "aes256-gcm@openssh.com",
        "hmac-sha2-512",
    )
    cap_path = tmp_path / "traffic.pcapng"
    cap_path.write_bytes(
        _wrap_pcapng(
            [
                _eth_ipv4_tcp("192.168.1.5", 49152, "198.51.100.10", 443, ch),
                _eth_ipv4_tcp("198.51.100.10", 443, "192.168.1.5", 49152, sh),
                _eth_ipv4_tcp("198.51.100.22", 22, "192.168.1.5", 49153, ssh_pq),
            ]
        )
    )

    analysis, report = audit_pcap_file(cap_path, data_lifetime_years=10.0, quantum_horizon_years=10.0)
    assert analysis.capture_format == "pcapng"
    assert len(analysis.tls_flows) == 1
    assert analysis.tls_flows[0].selected_group == "X25519"
    assert analysis.ssh_flows[0].pq_kex_supported is True

    rc = main(["pcap", str(cap_path), "--format", "json", "--require-pq-kex"])
    assert rc == 2  # legacy.example.com TLS flow lacks hybrid PQC
    out = json.loads(capsys.readouterr().out)
    assert out["pcap"]["capture_format"] == "pcapng"
    assert len(out["pcap"]["tls_flows"]) == 1

    # MCP analyze_pcap tool test
    mcp_resp = handle_mcp_request(
        {
            "jsonrpc": "2.0",
            "id": 77,
            "method": "tools/call",
            "params": {"name": "analyze_pcap", "arguments": {"pcap_path": str(cap_path)}},
        }
    )
    assert mcp_resp is not None
    assert mcp_resp["result"]["isError"] is False
    mcp_data = json.loads(mcp_resp["result"]["content"][0]["text"])
    assert mcp_data["pcap"]["packet_count"] == 3


# ---------------------------------------------------------------------------
# 3. Built-in compliance policy packs & custom pqaudit.toml [policy] rules
# ---------------------------------------------------------------------------


def test_compliance_policy_packs_and_custom_toml_rules(tmp_path: Path, capsys):
    assert len(list_policies()) == 8
    assert resolve_policy_id("cnsa2") == "cnsa-2.0"
    assert resolve_policy_id("nist") == "nist-ir-8547"
    assert resolve_policy_id("2029") == "hyperscaler-2029"
    # 2026 US federal mandate: EO 14412 and its implementing OMB memo.
    assert resolve_policy_id("eo") == "eo-14412"
    assert resolve_policy_id("m-26-15") == "omb-m-26-15"
    # Bare "omb" now resolves to the current memo, not the superseded 2022 one.
    assert resolve_policy_id("omb") == "omb-m-26-15"
    assert resolve_policy_id("m-23-02") == "omb-m-23-02"

    # Build a report with AES-128 + RSA-2048 + Hybrid ML-KEM
    items = [
        pqaudit.make_discovery(source="config", location="nginx.conf", primitive="rsa", detail="RSA-2048 cert", internet_facing=True),
        pqaudit.make_discovery(source="config", location="nginx.conf", primitive="aes-128", detail="AES-128 cipher", internet_facing=True),
        pqaudit.make_discovery(source="config", location="nginx.conf", primitive="x25519mlkem768", detail="Hybrid KEM", internet_facing=True),
    ]
    plan = pqaudit.build_remediation_plan(items, data_lifetime_years=5.0, quantum_horizon_years=10.0)
    report = pqaudit.AuditReport(
        environment=pqaudit.ScanResult("3.12.0", "OpenSSL 3.5.0", ()),
        data_lifetime_years=5.0,
        quantum_horizon_years=10.0,
        plan=plan,
    )

    # CNSA 2.0 denies RSA and AES-128 strictly
    cnsa_eval = evaluate_policy(report, policy_id="cnsa-2.0")
    assert cnsa_eval.passed is False
    denied_prims = {v.primitive for v in cnsa_eval.violations}
    assert "RSA" in denied_prims
    assert "AES-128" in denied_prims

    # NIST IR 8547 with 5y lifetime / 10y horizon warns on RSA (2030 deprecation) without failing
    nist_eval = evaluate_policy(report, policy_id="nist-ir-8547")
    assert nist_eval.passed is True
    assert any(w.primitive == "RSA" for w in nist_eval.warnings)

    # Custom allow/deny overrides via pqaudit.toml
    toml_file = tmp_path / "pqaudit.toml"
    toml_file.write_text(
        """
[audit]
no_env = true

[policy]
pack = "nist-ir-8547"
deny = ["aes-128"]
allow = ["rsa"]
""",
        encoding="utf-8",
    )
    cfg = load_config(toml_file)
    assert cfg.policy.pack == "nist-ir-8547"
    assert "aes-128" in cfg.policy.deny
    assert "rsa" in cfg.policy.allow

    custom_eval = evaluate_policy(report, policy_id=cfg.policy.pack, custom_rules=cfg.policy)
    assert custom_eval.passed is False
    assert [v.primitive for v in custom_eval.violations] == ["AES-128"]
    assert all(w.primitive != "RSA" for w in custom_eval.warnings)

    # CLI `policies` subcommand and `audit --policy` exit code
    assert main(["policies", "--format", "json"]) == 0
    pol_json = json.loads(capsys.readouterr().out)
    assert len(pol_json) == len(COMPLIANCE_POLICIES)

    sample_py = tmp_path / "weak.py"
    sample_py.write_text("import hashlib\nh = hashlib.md5(b'secret')\n", encoding="utf-8")
    rc = main(["audit", "--no-env", "--path", str(sample_py), "--policy", "eu-pqc", "--format", "json"])
    assert rc == 2
    audit_out = json.loads(capsys.readouterr().out)
    assert audit_out["policy"]["policy_id"] == "eu-pqc"
    assert audit_out["policy"]["passed"] is False


def test_audit_cli_with_targets_file_and_ct_discovery_mocked(tmp_path: Path, capsys):
    tf = tmp_path / "fleet.txt"
    tf.write_text("example.com\nssh://git.example.com:22\n", encoding="utf-8")
    dummy_tls = pqaudit.TLSProbeResult(
        host="example.com",
        port=443,
        protocol="TLSv1.3",
        cipher_name="TLS_AES_256_GCM_SHA384",
        cipher_bits=256,
        cert_subject="CN=example.com",
        cert_not_after="2027-01-01",
        cert_key_algorithm="ECDSA",
        cert_key_bits=256,
        cert_sig_hash="SHA-256",
        negotiated_group="X25519MLKEM768",
        hybrid_pqc_supported=True,
    )
    dummy_ssh = pqaudit.SSHProbeResult(
        host="git.example.com",
        port=22,
        banner="SSH-2.0-OpenSSH_9.9",
        kex_algorithms=("mlkem768x25519-sha256",),
        pq_kex_supported=True,
        pq_kex_algorithms=("mlkem768x25519-sha256",),
    )
    with (
        patch("pqaudit.cli.discover_ct_hosts", return_value=("sub.example.com",)),
        patch(
            "pqaudit.cli.discover_tls_endpoint",
            side_effect=lambda target, timeout=5.0: (
                dummy_tls,
                (
                    pqaudit.make_discovery(
                        source="tls_endpoint",
                        location=f"tls://{target}",
                        primitive="x25519mlkem768",
                        detail="Hybrid PQC",
                        internet_facing=True,
                    ),
                ),
            ),
        ),
        patch(
            "pqaudit.cli.discover_ssh_endpoint",
            return_value=(
                dummy_ssh,
                (
                    pqaudit.make_discovery(
                        source="ssh_key",
                        location="ssh://git.example.com:22",
                        primitive="x25519mlkem768",
                        detail="Hybrid SSH KEX",
                        internet_facing=True,
                    ),
                ),
            ),
        ),
    ):
        rc = main(
            [
                "audit",
                "--no-env",
                "--targets-file",
                str(tf),
                "--discover-ct",
                "example.com",
                "--policy",
                "hyperscaler-2029",
                "--format",
                "json",
            ]
        )
    assert rc == 0
    data = json.loads(capsys.readouterr().out)
    assert data["policy"]["policy_id"] == "hyperscaler-2029"
    assert data["policy"]["passed"] is True
    assert len(data["tls_probes"]) == 2
    assert len(data["ssh_probes"]) == 1


@pytest.mark.parametrize(
    ("group", "primitive"),
    [(b"\x63\x99", "x25519kyber768draft00"), (b"\x11\xed", "secp384r1mlkem1024")],
)
def test_a_capture_names_the_post_quantum_group_the_client_offered(group, primitive):
    hello = build_tls13_client_hello("old.example.com", offer_hybrid_pqc=True)
    groups = b"\x11\xec\x11\xeb\x11\xed\x63\x99\x00\x1d"
    assert hello.count(groups) == 1
    hello = hello.replace(groups, group * 4 + b"\x00\x1d").replace(b"\x11\xec\x04\xc0", group + b"\x04\xc0")
    capture = _wrap_pcap([_eth_ipv4_tcp("10.0.0.2", 54321, "93.184.216.34", 443, hello)])
    found = {item.finding.primitive for item in parse_pcap_bytes(capture, location="old.pcap").discoveries}
    assert found == {classify(primitive).primitive}


def test_ct_lookup_talks_to_a_real_server() -> None:
    """The lookup once failed on every domain, and tests that replaced the whole function did not see it."""
    from http.server import BaseHTTPRequestHandler, HTTPServer
    import threading

    asked: list[str] = []

    class Log(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            asked.append(self.path)
            body = b'[{"name_value": "www.example.com\\n*.example.com"}, {"name_value": "mail.example.com"}, {"name_value": "example.org"}]'
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args: object) -> None:
            pass

    server = HTTPServer(("127.0.0.1", 0), Log)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        from pqaudit.fleet import discover_ct_hosts

        hosts = discover_ct_hosts("example.com", base_url=f"http://127.0.0.1:{server.server_port}/")
    finally:
        server.shutdown()
        server.server_close()
    assert asked == ["/?q=%25.example.com&output=json"]
    assert set(hosts) == {"example.com", "www.example.com", "mail.example.com"}
