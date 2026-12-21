import io
import json
from pathlib import Path
import struct
import tempfile

from pqaudit.classify import Exposure
from pqaudit.filescan import scan_path
from pqaudit.mcp import (
    MCP_PROTOCOL_VERSION,
    MCP_TOOLS,
    SUPPORTED_MCP_PROTOCOL_VERSIONS,
    handle_mcp_request,
    serve_mcp_stdio,
)
from pqaudit.report import fails_pq_kex_policy
from pqaudit.ssh import (
    SSHProbeResult,
    discoveries_from_ssh_probe,
    parse_ssh_kexinit_payload,
    parse_ssh_target,
)
from pqaudit.tls import (
    TLSProbeResult,
    build_tls13_client_hello,
    discoveries_from_tls_probe,
    parse_endpoint_target,
    parse_tls_server_hello,
)


def _build_synthetic_server_hello(group_id: int, hrr: bool = False) -> bytes:
    random_bytes = (
        bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")
        if hrr
        else b"\x11" * 32
    )
    ks_data = struct.pack("!H", group_id) if hrr else struct.pack("!HH", group_id, 4) + b"\xaa\xbb\xcc\xdd"
    ext = struct.pack("!HH", 0x0033, len(ks_data)) + ks_data
    body = (
        b"\x03\x03"
        + random_bytes
        + b"\x00"  # empty session_id
        + struct.pack("!H", 0x1302)  # TLS_AES_256_GCM_SHA384
        + b"\x00"
        + struct.pack("!H", len(ext))
        + ext
    )
    hs = b"\x02" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x03" + struct.pack("!H", len(hs)) + hs


def _build_synthetic_kexinit(
    kex: str,
    host_keys: str,
    ciphers: str,
    macs: str,
) -> bytes:
    def _namelist(s: str) -> bytes:
        b = s.encode("ascii")
        return struct.pack("!I", len(b)) + b

    return (
        bytes([20])
        + (b"\x42" * 16)
        + _namelist(kex)
        + _namelist(host_keys)
        + _namelist(ciphers)
        + _namelist(ciphers)
        + _namelist(macs)
        + _namelist(macs)
    )


def test_raw_tls13_hybrid_client_hello_and_server_hello_parsing():
    ch = build_tls13_client_hello("example.com", offer_hybrid_pqc=True)
    # Valid TLS Handshake record (0x16 0x03 0x01) containing ClientHello (0x01)
    assert ch[:3] == b"\x16\x03\x01"
    assert ch[5] == 0x01
    # Contains X25519MLKEM768 group codepoint 0x11ec and full >1216-byte hybrid share
    assert b"\x11\xec\x04\xc0" in ch
    assert len(ch) > 1300

    # ServerHello with X25519MLKEM768
    group, alert = parse_tls_server_hello(_build_synthetic_server_hello(0x11EC))
    assert group == "X25519MLKEM768"
    assert alert is False

    # HelloRetryRequest requesting SecP256r1MLKEM768
    group_hrr, alert_hrr = parse_tls_server_hello(_build_synthetic_server_hello(0x11EB, hrr=True))
    assert group_hrr == "SecP256r1MLKEM768"
    assert alert_hrr is False

    # ServerHello classical X25519
    group_cl, alert_cl = parse_tls_server_hello(_build_synthetic_server_hello(0x001D))
    assert group_cl == "X25519"
    assert alert_cl is False

    # TLS Alert record (middlebox/server rejection)
    group_al, is_al = parse_tls_server_hello(b"\x15\x03\x03\x00\x02\x02\x28")
    assert group_al is None
    assert is_al is True


def test_endpoint_target_parsing_and_starttls_modes():
    assert parse_endpoint_target("example.com") == ("example.com", 443, None)
    assert parse_endpoint_target("https://example.com:8443/path") == ("example.com", 8443, None)
    assert parse_endpoint_target("smtp://mail.example.com") == ("mail.example.com", 587, "smtp")
    assert parse_endpoint_target("mail.example.com:25") == ("mail.example.com", 25, "smtp")
    assert parse_endpoint_target("smtps://mail.example.com") == ("mail.example.com", 465, None)
    assert parse_endpoint_target("imap://mail.example.com") == ("mail.example.com", 143, "imap")
    assert parse_endpoint_target("imaps://mail.example.com") == ("mail.example.com", 993, None)
    assert parse_endpoint_target("pop3://mail.example.com") == ("mail.example.com", 110, "pop3")
    assert parse_endpoint_target("[::1]:587") == ("::1", 587, "smtp")


def test_ssh_kexinit_parsing_and_discoveries():
    assert parse_ssh_target("github.com") == ("github.com", 22)
    assert parse_ssh_target("ssh://git@github.com:2222") == ("github.com", 2222)

    pq_payload = _build_synthetic_kexinit(
        "mlkem768x25519-sha256,curve25519-sha256",
        "ssh-ed25519,rsa-sha2-512",
        "chacha20-poly1305@openssh.com,aes256-gcm@openssh.com",
        "hmac-sha2-512-etm@openssh.com",
    )
    kex, hkeys, ciphers, macs = parse_ssh_kexinit_payload(pq_payload)
    assert "mlkem768x25519-sha256" in kex
    assert "ssh-ed25519" in hkeys

    pq_probe = SSHProbeResult(
        host="ssh.example.com",
        port=22,
        banner="SSH-2.0-OpenSSH_9.9",
        kex_algorithms=kex,
        host_key_algorithms=hkeys,
        ciphers=ciphers,
        macs=macs,
        pq_kex_supported=True,
        pq_kex_algorithms=("mlkem768x25519-sha256",),
    )
    pq_items = discoveries_from_ssh_probe(pq_probe)
    assert any(i.finding.primitive == "Hybrid X25519MLKEM768" and i.finding.exposure is Exposure.ACCEPTABLE for i in pq_items)

    legacy_probe = SSHProbeResult(
        host="old.example.com",
        port=22,
        banner="SSH-2.0-OpenSSH_7.4",
        kex_algorithms=("diffie-hellman-group14-sha1",),
        host_key_algorithms=("ssh-rsa",),
        ciphers=("3des-cbc",),
        macs=("hmac-sha1",),
        pq_kex_supported=False,
    )
    legacy_items = discoveries_from_ssh_probe(legacy_probe)
    assert any(i.finding.exposure is Exposure.CLASSICALLY_BROKEN for i in legacy_items)


def test_require_pq_kex_policy_and_middlebox_warning():
    pq_tls = TLSProbeResult(
        host="cloudflare.com",
        port=443,
        protocol="TLSv1.3",
        cipher_name="TLS_AES_256_GCM_SHA384",
        cipher_bits=256,
        negotiated_group="X25519MLKEM768",
        hybrid_pqc_supported=True,
        server_hint="Cloudflare",
        cert_subject="CN=cloudflare.com",
        cert_not_after=None,
        cert_key_algorithm="ecdsa",
        cert_key_bits=256,
        cert_sig_hash="sha-256",
    )
    classical_tls = TLSProbeResult(
        host="legacy.example.com",
        port=443,
        protocol="TLSv1.3",
        cipher_name="TLS_AES_128_GCM_SHA256",
        cipher_bits=128,
        negotiated_group="X25519",
        hybrid_pqc_supported=False,
        middlebox_intolerance=True,
        server_hint="Nginx",
        cert_subject="CN=legacy.example.com",
        cert_not_after=None,
        cert_key_algorithm="rsa",
        cert_key_bits=2048,
        cert_sig_hash="sha-256",
    )
    assert fails_pq_kex_policy(tls_probes=(pq_tls,)) is False
    assert fails_pq_kex_policy(tls_probes=(pq_tls, classical_tls)) is True

    items = discoveries_from_tls_probe(classical_tls)
    assert any("middlebox" in i.detail.lower() and "Nginx" in i.detail for i in items)


def test_dockerfile_crypto_scanning():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "Dockerfile").write_text(
            "FROM python:3.12-slim\n"
            "RUN openssl genrsa -out /tmp/key.pem 2048\n"
            "RUN openssl dhparam -out /tmp/dh.pem 2048\n"
            "RUN openssl req -new -sha1 -key /tmp/key.pem -out /tmp/req.csr\n",
            encoding="utf-8",
        )
        items = scan_path(root)
        primitives = {i.finding.primitive for i in items}
        assert "RSA" in primitives
        assert "Finite-field Diffie-Hellman" in primitives
        assert "SHA-1" in primitives


def test_mcp_server_jsonrpc_lifecycle_and_tools():
    init_resp = handle_mcp_request({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    assert init_resp is not None
    assert init_resp["result"]["serverInfo"]["name"] == "pqaudit"

    assert handle_mcp_request({"jsonrpc": "2.0", "method": "notifications/initialized"}) is None

    list_resp = handle_mcp_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    assert list_resp is not None
    names = {t["name"] for t in list_resp["result"]["tools"]}
    assert {"classify_primitive", "audit_path", "probe_tls", "probe_ssh", "list_pqc_standards"} <= names

    call_resp = handle_mcp_request(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "classify_primitive", "arguments": {"primitive": "ml-kem-1024"}},
        }
    )
    assert call_resp is not None
    assert call_resp["result"]["isError"] is False
    body = json.loads(call_resp["result"]["content"][0]["text"])
    assert body["exposure"] == "acceptable"

    # Full stdio loop test
    stdin = io.StringIO(
        json.dumps({"jsonrpc": "2.0", "id": 10, "method": "ping"}) + "\n"
        + json.dumps({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {"name": "list_pqc_standards", "arguments": {}},
        }) + "\n"
    )
    stdout = io.StringIO()
    assert serve_mcp_stdio(stdin=stdin, stdout=stdout) == 0
    lines = [json.loads(line) for line in stdout.getvalue().splitlines() if line.strip()]
    assert len(lines) == 2
    assert lines[0]["id"] == 10
    assert lines[1]["id"] == 11
    assert lines[1]["result"]["isError"] is False


def test_initialize_only_reports_a_protocol_version_it_implements():
    # The handler used to echo back whatever protocolVersion arrived, so a client
    # asking for a spec revision this server has never implemented was told the
    # server spoke it. Echo only known revisions; otherwise state our own.
    for version in sorted(SUPPORTED_MCP_PROTOCOL_VERSIONS):
        resp = handle_mcp_request(
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": version}}
        )
        assert resp["result"]["protocolVersion"] == version

    for unknown in ("1999-01-01", "", None, 7):
        resp = handle_mcp_request(
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": unknown}}
        )
        assert resp["result"]["protocolVersion"] == MCP_PROTOCOL_VERSION

    resp = handle_mcp_request({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    assert resp["result"]["protocolVersion"] == MCP_PROTOCOL_VERSION
    assert MCP_PROTOCOL_VERSION in SUPPORTED_MCP_PROTOCOL_VERSIONS


def test_every_mcp_tool_and_parameter_carries_a_description():
    # Undescribed parameters are what dragged enrich_sbom and analyze_pcap to the
    # bottom of the tool-definition quality ratings: an agent cannot choose a
    # parameter it has been told nothing about.
    for tool in MCP_TOOLS:
        assert tool["description"].strip(), f"{tool['name']} has no description"
        for param, schema in tool["inputSchema"].get("properties", {}).items():
            assert schema.get("description", "").strip(), (
                f"{tool['name']}.{param} has no description"
            )
