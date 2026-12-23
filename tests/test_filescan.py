import base64
from pathlib import Path
import struct
import tempfile

import pytest

from pqaudit.classify import Exposure, classify
from pqaudit.filescan import parse_x509_der, scan_path


def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _der_tlv(tag: int, body: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(body)) + body


def _build_synthetic_x509_der(pubkey_oid_bytes: bytes, sig_oid_bytes: bytes, spki_bits: bytes = b"\x00\x01") -> bytes:
    # Build minimal valid DER Certificate -> TBSCertificate + signatureAlgorithm + signatureValue
    version = _der_tlv(0xA0, _der_tlv(0x02, b"\x02"))
    serial = _der_tlv(0x02, b"\x01")
    sig_alg = _der_tlv(0x30, _der_tlv(0x06, sig_oid_bytes))
    issuer = _der_tlv(0x30, b"")
    validity = _der_tlv(0x30, b"")
    subject = _der_tlv(0x30, b"")
    spki_alg = _der_tlv(0x30, _der_tlv(0x06, pubkey_oid_bytes))
    spki = _der_tlv(0x30, spki_alg + _der_tlv(0x03, spki_bits))
    tbs = _der_tlv(0x30, version + serial + sig_alg + issuer + validity + subject + spki)
    sig_val = _der_tlv(0x03, b"\x00\x00")
    return _der_tlv(0x30, tbs + sig_alg + sig_val)


def _pem_cert(der: bytes) -> str:
    b64 = base64.b64encode(der).decode("ascii")
    return f"-----BEGIN CERTIFICATE-----\n{b64}\n-----END CERTIFICATE-----\n"


def _ssh_rsa_pub(bits: int = 2048) -> str:
    def _chunk(data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + data

    modulus = (1 << (bits - 1)) | 1
    mod_bytes = b"\x00" + modulus.to_bytes((modulus.bit_length() + 7) // 8, "big")
    blob = _chunk(b"ssh-rsa") + _chunk(b"\x01\x00\x01") + _chunk(mod_bytes)
    return f"ssh-rsa {base64.b64encode(blob).decode('ascii')} admin@clinic.local\n"


def test_parse_x509_der_rsa_and_sha1_and_mldsa():
    # rsaEncryption (1.2.840.113549.1.1.1) + sha1WithRSAEncryption (1.2.840.113549.1.1.5)
    rsa_oid = bytes.fromhex("2a864886f70d010101")
    sha1_rsa_oid = bytes.fromhex("2a864886f70d010105")
    modulus_int = (1 << 2047) | 1
    mod_bytes = b"\x00" + modulus_int.to_bytes(256, "big")
    rsa_pub_seq = _der_tlv(0x30, _der_tlv(0x02, mod_bytes) + _der_tlv(0x02, b"\x01\x00\x01"))
    der = _build_synthetic_x509_der(rsa_oid, sha1_rsa_oid, b"\x00" + rsa_pub_seq)

    pk, bits, sig_hash = parse_x509_der(der)
    assert pk == "rsa"
    assert bits == 2048
    assert sig_hash == "sha-1"

    # id-ml-dsa-65 (2.16.840.1.101.3.4.3.18)
    mldsa65_oid = bytes.fromhex("608648016503040312")
    sha384_ecdsa_oid = bytes.fromhex("2a8648ce3d040303")
    der_pqc = _build_synthetic_x509_der(mldsa65_oid, sha384_ecdsa_oid)
    pk2, bits2, sig_hash2 = parse_x509_der(der_pqc)
    assert pk2 == "ml-dsa-65"
    assert bits2 is None
    assert sig_hash2 == "sha-384"


def test_scan_path_discovers_ssh_keys_certs_and_manifests():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "id_rsa.pub").write_text(_ssh_rsa_pub(2048), encoding="utf-8")
        (root / "authorized_keys").write_text(
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey user@host\n",
            encoding="utf-8",
        )
        (root / "legacy.key").write_text(
            "-----BEGIN RSA PRIVATE KEY-----\nFAKE\n-----END RSA PRIVATE KEY-----\n",
            encoding="utf-8",
        )

        # Certificate with ECDSA key + SHA-1 signature
        ec_oid = bytes.fromhex("2a8648ce3d0201")
        sha1_ecdsa_oid = bytes.fromhex("2a8648ce3d0401")
        (root / "server.pem").write_text(_pem_cert(_build_synthetic_x509_der(ec_oid, sha1_ecdsa_oid)), encoding="utf-8")

        # Multi-ecosystem manifests
        (root / "requirements.txt").write_text("rsa>=4.9\nparamiko==3.5.0\nflask==3.0\n", encoding="utf-8")
        (root / "package.json").write_text('{"dependencies": {"jsonwebtoken": "^9.0.0", "express": "^4.0"}}', encoding="utf-8")
        (root / "go.mod").write_text("module example.com/app\nrequire golang.org/x/crypto v0.31.0\n", encoding="utf-8")
        (root / "Cargo.toml").write_text('[dependencies]\nrustls = "0.23"\nml-kem = "0.2"\n', encoding="utf-8")

        # Skipped directory
        nm = root / "node_modules"
        nm.mkdir()
        (nm / "ignored.pub").write_text("ssh-rsa AAAA ignored\n", encoding="utf-8")

        items = scan_path(root)
        locations = {item.location for item in items}
        primitives = {item.finding.primitive for item in items}

        assert "id_rsa.pub" in locations
        assert "authorized_keys" in locations
        assert "legacy.key" in locations
        assert "server.pem" in locations
        assert "requirements.txt (rsa)" in locations
        assert "requirements.txt (paramiko)" in locations
        assert "package.json (jsonwebtoken)" in locations
        assert "go.mod (golang.org/x/crypto)" in locations
        assert "Cargo.toml (rustls)" in locations
        assert "Cargo.toml (ml-kem)" in locations
        assert not any("node_modules" in loc for loc in locations)

        assert "RSA" in primitives
        assert "Ed25519" in primitives
        assert "ECDSA" in primitives
        assert "SHA-1" in primitives
        assert "ML-KEM (FIPS 203)" in primitives

        rsa_pub = next(i for i in items if i.location == "id_rsa.pub")
        assert "2048-bit" in rsa_pub.detail
        assert rsa_pub.finding.exposure is Exposure.BROKEN


def test_x509_expiry_and_self_signed_detection():
    from datetime import datetime, timezone
    from pqaudit.filescan import _scan_pem_certificates, parse_x509_metadata
    from pqaudit.risk import Priority, assess_item

    # Build a cert with explicit UTCTime validity (expired in 2020) and identical issuer/subject
    ec_oid = bytes.fromhex("2a8648ce3d0201")
    sha256_ecdsa_oid = bytes.fromhex("2a8648ce3d040302")
    version = _der_tlv(0xA0, _der_tlv(0x02, b"\x02"))
    serial = _der_tlv(0x02, b"\x01")
    sig_alg = _der_tlv(0x30, _der_tlv(0x06, sha256_ecdsa_oid))
    dn = _der_tlv(0x30, _der_tlv(0x0C, b"CN=expired.clinic"))
    validity = _der_tlv(
        0x30,
        _der_tlv(0x17, b"190101000000Z") + _der_tlv(0x17, b"200101000000Z"),
    )
    spki = _der_tlv(0x30, _der_tlv(0x30, _der_tlv(0x06, ec_oid)) + _der_tlv(0x03, b"\x00\x01"))
    tbs = _der_tlv(0x30, version + serial + sig_alg + dn + validity + dn + spki)
    der = _der_tlv(0x30, tbs + sig_alg + _der_tlv(0x03, b"\x00\x00"))

    info = parse_x509_metadata(der)
    assert info.is_self_signed is True
    assert info.not_after == datetime(2020, 1, 1, 0, 0, tzinfo=timezone.utc)

    items = _scan_pem_certificates(
        Path("expired.pem"),
        _pem_cert(der),
        Path("."),
        now=datetime(2026, 12, 17, tzinfo=timezone.utc),
    )
    assert len(items) == 1
    assert "EXPIRED on 2020-01-01" in items[0].detail
    assert "self-signed" in items[0].detail

    remediation = assess_item(items[0], data_lifetime_years=1.0, quantum_horizon_years=20.0)
    assert remediation.priority is Priority.P0


@pytest.mark.parametrize(
    ("arc", "primitive"),
    [
        ("4.1", "ML-KEM-512"),
        ("4.2", "ML-KEM-768"),
        ("4.3", "ML-KEM-1024"),
        ("3.18", "ML-DSA-65"),
        ("3.33", "ML-DSA-65"),
        ("3.20", "SLH-DSA"),
        ("3.31", "SLH-DSA"),
        ("3.46", "SLH-DSA"),
    ],
)
def test_nist_pqc_key_oids_are_named(arc, primitive, tmp_path):
    family, number = (int(part) for part in arc.split("."))
    oid = bytes.fromhex("6086480165030400")[:-1] + bytes([family, number])
    (tmp_path / "server.pem").write_text(_pem_cert(_build_synthetic_x509_der(oid, oid)), encoding="utf-8")
    assert classify(primitive).primitive in {item.finding.primitive for item in scan_path(tmp_path)}


def test_certificate_subject_is_read_from_the_certificate():
    def attribute(oid: str, value: bytes, tag: int = 0x0C) -> bytes:
        return _der_tlv(0x31, _der_tlv(0x30, _der_tlv(0x06, bytes.fromhex(oid)) + _der_tlv(tag, value)))

    from pqaudit.filescan import _format_der_name

    name = (
        attribute("550406", b"DE", 0x13)
        + attribute("55040a", "Müller".encode("utf-16-be"), 0x1E)
        + attribute("550403", b"a.example\x1b[31m")
        + attribute("2a864886f70d010901", b"root@a.example")
    )
    assert _format_der_name(name) == "countryName=DE, organizationName=Müller, commonName=a.example[31m"
    assert _format_der_name(b"") is None


@pytest.mark.parametrize(
    ("last_arc", "primitive"),
    [
        *((n, "Composite ML-DSA-44") for n in range(37, 41)),
        *((n, "Composite ML-DSA-65") for n in range(41, 49)),
        *((n, "Composite ML-DSA-87") for n in range(49, 55)),
    ],
)
def test_composite_certificates_from_rfc_10073(tmp_path: Path, last_arc: int, primitive: str):
    # 1.3.6.1.5.5.7.6.<last_arc>
    oid = bytes([0x2B, 6, 1, 5, 5, 7, 6, last_arc])
    (tmp_path / "server.pem").write_text(_pem_cert(_build_synthetic_x509_der(oid, oid)), encoding="utf-8")
    assert [i.finding.primitive for i in scan_path(tmp_path)] == [primitive]
    assert classify(primitive).exposure is Exposure.ACCEPTABLE


def test_neighbouring_identifiers_are_not_composites(tmp_path: Path):
    for arc in (36, 55):
        oid = bytes([0x2B, 6, 1, 5, 5, 7, 6, arc])
        assert parse_x509_der(_build_synthetic_x509_der(oid, oid))[0] == f"1.3.6.1.5.5.7.6.{arc}"
