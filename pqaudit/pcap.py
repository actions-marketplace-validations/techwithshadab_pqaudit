"""Pure-stdlib passive PCAP / PCAPNG TLS and SSH handshake analyzer.

Parses classic `.pcap` (microsecond and nanosecond, little/big endian) and
`.pcapng` (SHB/IDB/EPB/SPB) network captures offline with zero external
dependencies (`libpcap`/`scapy` not required). Extracts TLS ClientHello,
ServerHello, and unencrypted TLS 1.2 leaf X.509 Certificates plus SSHv2
identification banners and RFC 4253 SSH_MSG_KEXINIT algorithm offers.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import socket
import struct
from typing import Any

from .classify import pq_group_primitive
from .filescan import parse_x509_der
from .inventory import DiscoveryItem, make_discovery
from .report import AuditReport
from .risk import build_remediation_plan, resolve_horizon
from .scan import ScanResult
from .ssh import (
    _map_ssh_cipher_primitive,
    _map_ssh_hostkey_primitive,
    _map_ssh_kex_primitive,
    _map_ssh_mac_primitive,
    is_mlkem_ssh_kex,
    is_pq_ssh_kex,
    parse_ssh_kexinit_payload,
    ssh_kex_pq_family,
)
from .tls import TLS_NAMED_GROUPS, is_hybrid_pqc_group


# Classic PCAP magic numbers
_PCAP_LE_USEC = b"\xd4\xc3\xb2\xa1"
_PCAP_BE_USEC = b"\xa1\xb2\xc3\xd4"
_PCAP_LE_NSEC = b"\x4d\x3c\xb2\xa1"
_PCAP_BE_NSEC = b"\xa1\xb2\x3c\x4d"
_PCAPNG_SHB = b"\x0a\x0d\x0d\x0a"

# Link-layer types (DLT)
_DLT_NULL = 0
_DLT_EN10MB = 1
_DLT_RAW = 101
_DLT_LOOP = 108
_DLT_LINUX_SLL = 113
_DLT_LINUX_SLL2 = 276

# TLS record / handshake constants
_TLS_CONTENT_HANDSHAKE = 0x16
_TLS_HS_CLIENT_HELLO = 0x01
_TLS_HS_SERVER_HELLO = 0x02
_TLS_HS_CERTIFICATE = 0x0B

_TLS_VERSION_NAMES: dict[int, str] = {
    0x0300: "SSLv3",
    0x0301: "TLSv1.0",
    0x0302: "TLSv1.1",
    0x0303: "TLSv1.2",
    0x0304: "TLSv1.3",
}

# Common IANA TLS cipher suites -> (name, primitive_for_symmetric, kex_or_auth_hint)
_TLS_CIPHER_SUITES: dict[int, tuple[str, str, str | None]] = {
    # TLS 1.3
    0x1301: ("TLS_AES_128_GCM_SHA256", "aes-128", None),
    0x1302: ("TLS_AES_256_GCM_SHA384", "aes-256", None),
    0x1303: ("TLS_CHACHA20_POLY1305_SHA256", "chacha20-poly1305", None),
    0x1304: ("TLS_AES_128_CCM_SHA256", "aes-128", None),
    # TLS 1.2 ECDHE
    0xC02B: ("TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", "aes-128", "ecdh"),
    0xC02C: ("TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", "aes-256", "ecdh"),
    0xC02F: ("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "aes-128", "ecdh"),
    0xC030: ("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "aes-256", "ecdh"),
    0xCCA8: ("TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", "chacha20-poly1305", "ecdh"),
    0xCCA9: ("TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", "chacha20-poly1305", "ecdh"),
    0xC013: ("TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", "sha-1", "ecdh"),
    0xC014: ("TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA", "sha-1", "ecdh"),
    # TLS 1.2 DHE / RSA
    0x009E: ("TLS_DHE_RSA_WITH_AES_128_GCM_SHA256", "aes-128", "dh"),
    0x009F: ("TLS_DHE_RSA_WITH_AES_256_GCM_SHA384", "aes-256", "dh"),
    0x009C: ("TLS_RSA_WITH_AES_128_GCM_SHA256", "aes-128", "rsa"),
    0x009D: ("TLS_RSA_WITH_AES_256_GCM_SHA384", "aes-256", "rsa"),
    0x002F: ("TLS_RSA_WITH_AES_128_CBC_SHA", "sha-1", "rsa"),
    0x0035: ("TLS_RSA_WITH_AES_256_CBC_SHA", "sha-1", "rsa"),
    # Legacy / classically broken
    0x000A: ("TLS_RSA_WITH_3DES_EDE_CBC_SHA", "3des", "rsa"),
    0x0005: ("TLS_RSA_WITH_RC4_128_SHA", "rc4", "rsa"),
    0x0004: ("TLS_RSA_WITH_RC4_128_MD5", "rc4", "rsa"),
}

_HRR_RANDOM = bytes.fromhex(
    "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c"
)


@dataclass(frozen=True)
class PcapTLSFlow:
    """One passively observed TLS handshake flow from a packet capture."""

    client: str
    server: str
    sni: str | None = None
    tls_version: str | None = None
    cipher_suite: str | None = None
    offered_groups: tuple[str, ...] = ()
    selected_group: str | None = None
    hybrid_pqc_offered: bool = False
    hybrid_pqc_selected: bool = False
    cert_key_algorithm: str | None = None
    cert_key_bits: int | None = None
    cert_sig_hash: str | None = None
    cert_expired: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "client": self.client,
            "server": self.server,
            "sni": self.sni,
            "tls_version": self.tls_version,
            "cipher_suite": self.cipher_suite,
            "offered_groups": list(self.offered_groups),
            "selected_group": self.selected_group,
            "hybrid_pqc_offered": self.hybrid_pqc_offered,
            "hybrid_pqc_selected": self.hybrid_pqc_selected,
            "cert_key_algorithm": self.cert_key_algorithm,
            "cert_key_bits": self.cert_key_bits,
            "cert_sig_hash": self.cert_sig_hash,
            "cert_expired": self.cert_expired,
        }


@dataclass(frozen=True)
class PcapSSHFlow:
    """One passively observed SSHv2 negotiation flow from a packet capture."""

    endpoint: str
    peer: str
    banner: str | None = None
    kex_algorithms: tuple[str, ...] = ()
    host_key_algorithms: tuple[str, ...] = ()
    ciphers: tuple[str, ...] = ()
    macs: tuple[str, ...] = ()
    pq_kex_supported: bool = False
    pq_kex_algorithms: tuple[str, ...] = ()
    mlkem_kex_algorithms: tuple[str, ...] = ()
    pq_kex_family: str | None = None

    @property
    def mlkem_kex_supported(self) -> bool:
        """True only for FIPS 203 ML-KEM, as with the live SSH prober."""
        return bool(self.mlkem_kex_algorithms)

    def to_dict(self) -> dict[str, Any]:
        return {
            "endpoint": self.endpoint,
            "peer": self.peer,
            "banner": self.banner,
            "kex_algorithms": list(self.kex_algorithms),
            "host_key_algorithms": list(self.host_key_algorithms),
            "ciphers": list(self.ciphers),
            "macs": list(self.macs),
            "pq_kex_supported": self.pq_kex_supported,
            "pq_kex_algorithms": list(self.pq_kex_algorithms),
            "mlkem_kex_supported": self.mlkem_kex_supported,
            "mlkem_kex_algorithms": list(self.mlkem_kex_algorithms),
            "pq_kex_family": self.pq_kex_family,
        }


@dataclass(frozen=True)
class PcapAnalysisResult:
    """Aggregated passive cryptographic discovery from a PCAP / PCAPNG capture."""

    path: str
    capture_format: str
    packet_count: int
    tls_flows: tuple[PcapTLSFlow, ...] = ()
    ssh_flows: tuple[PcapSSHFlow, ...] = ()
    discoveries: tuple[DiscoveryItem, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "capture_format": self.capture_format,
            "packet_count": self.packet_count,
            "tls_flows": [f.to_dict() for f in self.tls_flows],
            "ssh_flows": [f.to_dict() for f in self.ssh_flows],
            "discoveries": [d.to_dict() for d in self.discoveries],
        }


def is_supported_pcap_file(path: str | Path) -> bool:
    """Return True if path has a .pcap, .pcapng, or .cap suffix."""
    return Path(path).suffix.lower() in (".pcap", ".pcapng", ".cap")


def _iter_pcap_packets(data: bytes) -> tuple[str, list[tuple[int, bytes]]]:
    """Decode raw PCAP or PCAPNG bytes into (format_name, [(link_type, raw_frame), ...])."""
    if len(data) < 24:
        raise ValueError("Capture file too short to contain a valid PCAP/PCAPNG header")

    magic = data[:4]
    if magic in (_PCAP_LE_USEC, _PCAP_BE_USEC, _PCAP_LE_NSEC, _PCAP_BE_NSEC):
        endian = "<" if magic in (_PCAP_LE_USEC, _PCAP_LE_NSEC) else ">"
        _, _, _, _, _, link_type = struct.unpack(f"{endian}HHiiii", data[4:24])
        link_type &= 0xFFFFFFFF
        packets: list[tuple[int, bytes]] = []
        pos = 24
        total = len(data)
        while pos + 16 <= total:
            _, _, incl_len, _ = struct.unpack(f"{endian}IIII", data[pos : pos + 16])
            pos += 16
            if incl_len > total - pos:
                break
            packets.append((link_type, data[pos : pos + incl_len]))
            pos += incl_len
        return ("pcap", packets)

    if magic == _PCAPNG_SHB:
        packets = []
        interfaces: list[int] = []
        endian = "<"
        pos = 0
        total = len(data)
        while pos + 12 <= total:
            block_type_raw = data[pos : pos + 4]
            if block_type_raw == _PCAPNG_SHB:
                if pos + 12 > total:
                    break
                bom = data[pos + 8 : pos + 12]
                if bom == b"\x4d\x3c\x2b\x1a":
                    endian = "<"
                elif bom == b"\x1a\x2b\x3c\x4d":
                    endian = ">"
                else:
                    raise ValueError("Invalid PCAPNG Section Header Block byte-order magic")
                block_len = struct.unpack(f"{endian}I", data[pos + 4 : pos + 8])[0]
                if block_len < 28 or pos + block_len > total:
                    break
                interfaces = []
                pos += block_len
                continue

            block_type, block_len = struct.unpack(f"{endian}II", data[pos : pos + 8])
            if block_len < 12 or pos + block_len > total:
                break
            body = data[pos + 8 : pos + block_len - 4]
            if block_type == 0x00000001 and len(body) >= 8:
                # Interface Description Block (IDB)
                link_type = struct.unpack(f"{endian}H", body[0:2])[0]
                interfaces.append(link_type)
            elif block_type == 0x00000006 and len(body) >= 20:
                # Enhanced Packet Block (EPB)
                iface_id, _, _, cap_len, _ = struct.unpack(f"{endian}IIIII", body[0:20])
                pkt_data = body[20 : 20 + cap_len]
                link_type = interfaces[iface_id] if iface_id < len(interfaces) else _DLT_EN10MB
                packets.append((link_type, pkt_data))
            elif block_type == 0x00000003 and len(body) >= 4:
                # Simple Packet Block (SPB)
                pkt_data = body[4:]
                link_type = interfaces[0] if interfaces else _DLT_EN10MB
                packets.append((link_type, pkt_data))
            pos += block_len
        return ("pcapng", packets)

    raise ValueError(f"Unsupported capture header magic: {magic.hex()}")


def _extract_tcp_segment(
    link_type: int,
    frame: bytes,
) -> tuple[str, int, str, int, bytes] | None:
    """Extract (src_ip, src_port, dst_ip, dst_port, tcp_payload) from a link-layer frame."""
    offset = 0
    ether_type: int | None = None

    if link_type == _DLT_EN10MB:
        if len(frame) < 14:
            return None
        ether_type = struct.unpack("!H", frame[12:14])[0]
        offset = 14
        # Strip stacked 802.1Q / 802.1ad VLAN tags
        while ether_type in (0x8100, 0x88A8, 0x9100) and offset + 4 <= len(frame):
            ether_type = struct.unpack("!H", frame[offset + 2 : offset + 4])[0]
            offset += 4
    elif link_type == _DLT_RAW:
        offset = 0
    elif link_type in (_DLT_NULL, _DLT_LOOP):
        if len(frame) < 4:
            return None
        offset = 4
    elif link_type == _DLT_LINUX_SLL:
        if len(frame) < 16:
            return None
        ether_type = struct.unpack("!H", frame[14:16])[0]
        offset = 16
    elif link_type == _DLT_LINUX_SLL2:
        if len(frame) < 20:
            return None
        ether_type = struct.unpack("!H", frame[0:2])[0]
        offset = 20
    else:
        return None

    if offset >= len(frame):
        return None

    if ether_type is not None and ether_type not in (0x0800, 0x86DD):
        return None

    ip_ver = frame[offset] >> 4
    if ip_ver == 4:
        if len(frame) < offset + 20:
            return None
        ihl = (frame[offset] & 0x0F) * 4
        total_len = struct.unpack("!H", frame[offset + 2 : offset + 4])[0]
        proto = frame[offset + 9]
        if proto != 6 or ihl < 20 or len(frame) < offset + ihl:
            return None
        src_ip = socket.inet_ntop(socket.AF_INET, frame[offset + 12 : offset + 16])
        dst_ip = socket.inet_ntop(socket.AF_INET, frame[offset + 16 : offset + 20])
        ip_end = min(len(frame), offset + total_len) if total_len >= ihl else len(frame)
        tcp_start = offset + ihl
    elif ip_ver == 6:
        if len(frame) < offset + 40:
            return None
        payload_len = struct.unpack("!H", frame[offset + 4 : offset + 6])[0]
        next_hdr = frame[offset + 6]
        src_ip = socket.inet_ntop(socket.AF_INET6, frame[offset + 8 : offset + 24])
        dst_ip = socket.inet_ntop(socket.AF_INET6, frame[offset + 24 : offset + 40])
        pos = offset + 40
        ip_end = min(len(frame), pos + payload_len) if payload_len > 0 else len(frame)
        # Skip basic IPv6 extension headers if present
        while next_hdr in (0, 43, 60) and pos + 2 <= ip_end:
            next_hdr = frame[pos]
            ext_len = (frame[pos + 1] + 1) * 8
            pos += ext_len
        if next_hdr != 6:
            return None
        tcp_start = pos
    else:
        return None

    if tcp_start + 20 > ip_end:
        return None
    src_port, dst_port = struct.unpack("!HH", frame[tcp_start : tcp_start + 4])
    data_off = ((frame[tcp_start + 12] >> 4) & 0x0F) * 4
    if data_off < 20 or tcp_start + data_off > ip_end:
        return None
    payload = frame[tcp_start + data_off : ip_end]
    if not payload:
        return None
    return (src_ip, src_port, dst_ip, dst_port, payload)


def _iter_tls_handshake_messages(stream: bytes) -> list[tuple[int, bytes]]:
    """Extract (handshake_type, body) tuples from contiguous TLS handshake records."""
    messages: list[tuple[int, bytes]] = []
    pos = 0
    total = len(stream)
    hs_buf = bytearray()

    while pos + 5 <= total:
        ctype = stream[pos]
        ver_major = stream[pos + 1]
        rec_len = struct.unpack("!H", stream[pos + 3 : pos + 5])[0]
        if ctype not in (0x14, 0x15, 0x16, 0x17) or ver_major != 0x03 or rec_len > 18432:
            break
        if pos + 5 + rec_len > total:
            break
        rec_payload = stream[pos + 5 : pos + 5 + rec_len]
        pos += 5 + rec_len
        if ctype == _TLS_CONTENT_HANDSHAKE:
            hs_buf.extend(rec_payload)

    hpos = 0
    hs_bytes = bytes(hs_buf)
    while hpos + 4 <= len(hs_bytes):
        hs_type = hs_bytes[hpos]
        hs_len = (hs_bytes[hpos + 1] << 16) | (hs_bytes[hpos + 2] << 8) | hs_bytes[hpos + 3]
        hpos += 4
        if hpos + hs_len > len(hs_bytes):
            break
        messages.append((hs_type, hs_bytes[hpos : hpos + hs_len]))
        hpos += hs_len

    return messages


def _parse_client_hello(body: bytes) -> dict[str, Any]:
    """Parse SNI, offered versions, cipher suites, and supported/key_share groups."""
    info: dict[str, Any] = {
        "sni": None,
        "versions": [],
        "groups": [],
        "cipher_suites": [],
    }
    if len(body) < 38:
        return info
    legacy_ver = struct.unpack("!H", body[0:2])[0]
    pos = 34  # 2 version + 32 random
    sid_len = body[pos]
    pos += 1 + sid_len
    if pos + 2 > len(body):
        return info
    cs_len = struct.unpack("!H", body[pos : pos + 2])[0]
    pos += 2
    if pos + cs_len > len(body):
        return info
    for off in range(0, cs_len, 2):
        if off + 2 <= cs_len:
            info["cipher_suites"].append(struct.unpack("!H", body[pos + off : pos + off + 2])[0])
    pos += cs_len
    if pos >= len(body):
        return info
    comp_len = body[pos]
    pos += 1 + comp_len
    if pos + 2 > len(body):
        return info
    ext_len = struct.unpack("!H", body[pos : pos + 2])[0]
    pos += 2
    ext_end = min(len(body), pos + ext_len)

    groups_seen: dict[str, None] = {}
    while pos + 4 <= ext_end:
        ext_type, elen = struct.unpack("!HH", body[pos : pos + 4])
        pos += 4
        if pos + elen > ext_end:
            break
        edata = body[pos : pos + elen]
        pos += elen

        if ext_type == 0x0000 and len(edata) >= 5:
            # server_name (SNI)
            list_len = struct.unpack("!H", edata[0:2])[0]
            epos = 2
            while epos + 3 <= min(len(edata), 2 + list_len):
                name_type = edata[epos]
                name_len = struct.unpack("!H", edata[epos + 1 : epos + 3])[0]
                epos += 3
                if name_type == 0 and epos + name_len <= len(edata):
                    info["sni"] = edata[epos : epos + name_len].decode("ascii", errors="ignore")
                    break
                epos += name_len
        elif ext_type == 0x000A and len(edata) >= 2:
            # supported_groups
            glen = struct.unpack("!H", edata[0:2])[0]
            for off in range(2, min(len(edata), 2 + glen), 2):
                if off + 2 <= len(edata):
                    gid = struct.unpack("!H", edata[off : off + 2])[0]
                    if gid in TLS_NAMED_GROUPS:
                        groups_seen.setdefault(TLS_NAMED_GROUPS[gid], None)
        elif ext_type == 0x0033 and len(edata) >= 2:
            # key_share client_shares
            slen = struct.unpack("!H", edata[0:2])[0]
            epos = 2
            while epos + 4 <= min(len(edata), 2 + slen):
                gid, klen = struct.unpack("!HH", edata[epos : epos + 4])
                epos += 4 + klen
                if gid in TLS_NAMED_GROUPS:
                    groups_seen.setdefault(TLS_NAMED_GROUPS[gid], None)
        elif ext_type == 0x002B and len(edata) >= 3:
            # supported_versions
            vlen = edata[0]
            for off in range(1, min(len(edata), 1 + vlen), 2):
                if off + 2 <= len(edata):
                    vid = struct.unpack("!H", edata[off : off + 2])[0]
                    if vid in _TLS_VERSION_NAMES:
                        info["versions"].append(_TLS_VERSION_NAMES[vid])

    if not info["versions"] and legacy_ver in _TLS_VERSION_NAMES:
        info["versions"].append(_TLS_VERSION_NAMES[legacy_ver])
    info["groups"] = list(groups_seen.keys())
    return info


def _parse_server_hello(body: bytes) -> dict[str, Any]:
    """Parse selected TLS version, cipher suite, and key_share named group."""
    info: dict[str, Any] = {
        "tls_version": None,
        "cipher_suite_id": None,
        "cipher_suite_name": None,
        "selected_group": None,
        "is_hrr": False,
    }
    if len(body) < 38:
        return info
    legacy_ver = struct.unpack("!H", body[0:2])[0]
    srv_random = body[2:34]
    info["is_hrr"] = srv_random == _HRR_RANDOM
    pos = 34
    sid_len = body[pos]
    pos += 1 + sid_len
    if pos + 3 > len(body):
        return info
    cs_id = struct.unpack("!H", body[pos : pos + 2])[0]
    info["cipher_suite_id"] = cs_id
    cs_meta = _TLS_CIPHER_SUITES.get(cs_id)
    info["cipher_suite_name"] = cs_meta[0] if cs_meta else f"0x{cs_id:04x}"
    pos += 3  # 2 cipher_suite + 1 compression_method

    selected_ver = _TLS_VERSION_NAMES.get(legacy_ver)
    if pos + 2 <= len(body):
        ext_len = struct.unpack("!H", body[pos : pos + 2])[0]
        pos += 2
        ext_end = min(len(body), pos + ext_len)
        while pos + 4 <= ext_end:
            ext_type, elen = struct.unpack("!HH", body[pos : pos + 4])
            pos += 4
            if pos + elen > ext_end:
                break
            edata = body[pos : pos + elen]
            pos += elen
            if ext_type == 0x002B and len(edata) >= 2:
                vid = struct.unpack("!H", edata[0:2])[0]
                if vid in _TLS_VERSION_NAMES:
                    selected_ver = _TLS_VERSION_NAMES[vid]
            elif ext_type == 0x0033 and len(edata) >= 2:
                gid = struct.unpack("!H", edata[0:2])[0]
                info["selected_group"] = TLS_NAMED_GROUPS.get(gid, f"0x{gid:04x}")

    info["tls_version"] = selected_ver
    return info


def _parse_certificate_message(body: bytes) -> dict[str, Any]:
    """Extract leaf X.509 certificate metadata from an unencrypted TLS 1.2 Certificate message."""
    if len(body) < 6:
        return {}
    list_len = (body[0] << 16) | (body[1] << 8) | body[2]
    if 3 + list_len > len(body) or list_len < 4:
        return {}
    cert_len = (body[3] << 16) | (body[4] << 8) | body[5]
    if 6 + cert_len > len(body) or cert_len < 32:
        return {}
    der = body[6 : 6 + cert_len]
    try:
        info = parse_x509_der(der)
    except Exception:
        return {}
    return {
        "cert_key_algorithm": info.key_algorithm,
        "cert_key_bits": info.key_bits,
        "cert_sig_hash": info.sig_hash,
        "cert_expired": info.expired,
    }


def _parse_ssh_stream(stream: bytes) -> dict[str, Any] | None:
    """Detect SSH-2.0 banner and binary SSH_MSG_KEXINIT packet in a TCP stream."""
    if not stream.startswith(b"SSH-"):
        return None
    nl = stream.find(b"\n")
    if nl == -1:
        return None
    banner = stream[:nl].decode("latin1", errors="replace").strip()
    pos = nl + 1
    result: dict[str, Any] = {
        "banner": banner,
        "kex": (),
        "host_keys": (),
        "ciphers": (),
        "macs": (),
    }
    if pos + 5 <= len(stream):
        pkt_len, pad_len = struct.unpack("!IB", stream[pos : pos + 5])
        if 2 <= pkt_len <= 65536 and pos + 4 + pkt_len <= len(stream):
            payload_len = pkt_len - 1 - pad_len
            if payload_len > 17:
                payload = stream[pos + 5 : pos + 5 + payload_len]
                try:
                    kex, host_keys, ciphers, macs = parse_ssh_kexinit_payload(payload)
                    result["kex"] = kex
                    result["host_keys"] = host_keys
                    result["ciphers"] = ciphers
                    result["macs"] = macs
                except ValueError:
                    pass
    return result


def _best_offered_pq_primitive(groups: tuple[str, ...] | list[str]) -> str:
    """Name the first ML-KEM group offered, or the Kyber draft when that is all there is."""
    offered = [g for g in groups if is_hybrid_pqc_group(g)]
    return pq_group_primitive(next((g for g in offered if "kyber" not in g.lower()), offered[0]))


def _discoveries_from_tls_flow(flow: PcapTLSFlow, capture_location: str) -> list[DiscoveryItem]:
    items: list[DiscoveryItem] = []
    target = flow.sni or flow.server
    loc = f"{capture_location} -> tls://{target}"

    # 1. Legacy TLS version check
    if flow.tls_version in ("SSLv3", "TLSv1.0", "TLSv1.1"):
        items.append(
            make_discovery(
                source="pcap",
                location=loc,
                primitive="sha-1",
                detail=f"Passive PCAP observed deprecated {flow.tls_version} session ({flow.client} -> {flow.server})",
                internet_facing=True,
            )
        )

    # 2. Key exchange group
    if flow.selected_group:
        if flow.hybrid_pqc_selected:
            prim = pq_group_primitive(flow.selected_group)
            detail = f"Passive PCAP observed hybrid PQC TLS key exchange `{flow.selected_group}` ({flow.tls_version or 'TLS'})"
        elif flow.selected_group.lower() in ("x25519", "x448"):
            prim = flow.selected_group.lower()
            detail = f"Passive PCAP observed classical TLS key exchange `{flow.selected_group}` ({flow.tls_version or 'TLS'})"
        elif flow.selected_group.lower().startswith("ffdhe"):
            prim = "dh"
            detail = f"Passive PCAP observed classical finite-field DH `{flow.selected_group}`"
        else:
            prim = "ecdh"
            detail = f"Passive PCAP observed classical ECDHE group `{flow.selected_group}`"
        items.append(
            make_discovery(
                source="pcap",
                location=loc,
                primitive=prim,
                detail=detail,
                internet_facing=True,
            )
        )
    elif flow.offered_groups:
        if flow.hybrid_pqc_offered:
            items.append(
                make_discovery(
                    source="pcap",
                    location=loc,
                    primitive=_best_offered_pq_primitive(flow.offered_groups),
                    detail=f"Passive PCAP ClientHello offered hybrid PQC group(s): {', '.join(flow.offered_groups)}",
                    internet_facing=True,
                )
            )
        else:
            items.append(
                make_discovery(
                    source="pcap",
                    location=loc,
                    primitive="ecdh",
                    detail=f"Passive PCAP ClientHello offered only classical groups: {', '.join(flow.offered_groups)}",
                    internet_facing=True,
                )
            )

    # 3. Negotiated cipher suite
    if flow.cipher_suite:
        matched_sym: str | None = None
        matched_kex: str | None = None
        for _, (cname, sym_prim, kex_prim) in _TLS_CIPHER_SUITES.items():
            if cname == flow.cipher_suite:
                matched_sym = sym_prim
                matched_kex = kex_prim
                break
        if matched_sym:
            items.append(
                make_discovery(
                    source="pcap",
                    location=loc,
                    primitive=matched_sym,
                    detail=f"Passive PCAP negotiated TLS cipher `{flow.cipher_suite}`",
                    internet_facing=True,
                )
            )
        if matched_kex and not flow.selected_group:
            items.append(
                make_discovery(
                    source="pcap",
                    location=loc,
                    primitive=matched_kex,
                    detail=f"Passive PCAP negotiated classical TLS 1.2 key exchange in `{flow.cipher_suite}`",
                    internet_facing=True,
                )
            )

    # 4. Leaf certificate (TLS 1.2 unencrypted Certificate message)
    if flow.cert_key_algorithm:
        bits_note = f"-{flow.cert_key_bits}" if flow.cert_key_bits else ""
        weak_note = (
            " (classically weak < 2048 bits)"
            if flow.cert_key_algorithm.upper() == "RSA" and flow.cert_key_bits and flow.cert_key_bits < 2048
            else ""
        )
        exp_note = " [EXPIRED]" if flow.cert_expired else ""
        items.append(
            make_discovery(
                source="pcap",
                location=loc,
                primitive=flow.cert_key_algorithm,
                detail=f"Passive PCAP leaf X.509 certificate uses {flow.cert_key_algorithm}{bits_note}{weak_note}{exp_note}",
                internet_facing=True,
            )
        )
        if flow.cert_sig_hash and flow.cert_sig_hash.lower() in ("md5", "sha-1", "sha1"):
            items.append(
                make_discovery(
                    source="pcap",
                    location=loc,
                    primitive=flow.cert_sig_hash,
                    detail=f"Passive PCAP leaf certificate signed with classically broken {flow.cert_sig_hash}",
                    internet_facing=True,
                )
            )

    return items


def _discoveries_from_ssh_flow(flow: PcapSSHFlow, capture_location: str) -> list[DiscoveryItem]:
    items: list[DiscoveryItem] = []
    loc = f"{capture_location} -> ssh://{flow.endpoint}"
    banner_note = f" ({flow.banner})" if flow.banner else ""
    seen: set[str] = set()

    for alg in flow.kex_algorithms:
        prim = _map_ssh_kex_primitive(alg)
        if prim and prim not in seen:
            seen.add(prim)
            items.append(
                make_discovery(
                    source="pcap",
                    location=loc,
                    primitive=prim,
                    detail=f"Passive PCAP SSH KEXINIT offers KEX `{alg}`{banner_note}",
                    internet_facing=True,
                )
            )
    for alg in flow.host_key_algorithms:
        prim = _map_ssh_hostkey_primitive(alg)
        if prim and prim not in seen:
            seen.add(prim)
            items.append(
                make_discovery(
                    source="pcap",
                    location=loc,
                    primitive=prim,
                    detail=f"Passive PCAP SSH KEXINIT offers host key `{alg}`{banner_note}",
                    internet_facing=True,
                )
            )
    for alg in flow.ciphers:
        prim = _map_ssh_cipher_primitive(alg)
        if prim and prim not in seen:
            seen.add(prim)
            items.append(
                make_discovery(
                    source="pcap",
                    location=loc,
                    primitive=prim,
                    detail=f"Passive PCAP SSH KEXINIT offers cipher `{alg}`{banner_note}",
                    internet_facing=True,
                )
            )
    for alg in flow.macs:
        prim = _map_ssh_mac_primitive(alg)
        if prim and prim not in seen:
            seen.add(prim)
            items.append(
                make_discovery(
                    source="pcap",
                    location=loc,
                    primitive=prim,
                    detail=f"Passive PCAP SSH KEXINIT offers MAC `{alg}`{banner_note}",
                    internet_facing=True,
                )
            )
    return items


MAX_PCAP_BYTES = 256_000_000  # 256 MiB; slice larger captures with editcap or tcpdump -c
MAX_PCAP_PACKETS = 2_000_000


def parse_pcap_bytes(data: bytes, location: str = "<capture>") -> PcapAnalysisResult:
    """Analyze raw PCAP or PCAPNG bytes offline for TLS and SSH cryptographic handshakes."""
    capture_format, packets = _iter_pcap_packets(data)

    # Accumulate directional TCP streams (capped per stream to keep memory bounded)
    streams: dict[tuple[str, int, str, int], bytearray] = {}
    for link_type, frame in packets:
        seg = _extract_tcp_segment(link_type, frame)
        if seg is None:
            continue
        src_ip, src_port, dst_ip, dst_port, payload = seg
        key = (src_ip, src_port, dst_ip, dst_port)
        buf = streams.setdefault(key, bytearray())
        if len(buf) < 65536:
            buf.extend(payload[: 65536 - len(buf)])

    # Group bidirectional conversations by canonical pair
    conversations: dict[tuple[tuple[str, int], tuple[str, int]], list[tuple[tuple[str, int], tuple[str, int], bytes]]] = {}
    for (sip, sport, dip, dport), buf in streams.items():
        a = (sip, sport)
        b = (dip, dport)
        pair = (a, b) if a <= b else (b, a)
        conversations.setdefault(pair, []).append((a, b, bytes(buf)))

    tls_flows: list[PcapTLSFlow] = []
    ssh_flows: list[PcapSSHFlow] = []
    discoveries: list[DiscoveryItem] = []

    for directions in conversations.values():
        ch_info: dict[str, Any] | None = None
        sh_info: dict[str, Any] | None = None
        cert_info: dict[str, Any] = {}
        client_ep: str | None = None
        server_ep: str | None = None

        for src_ep, dst_ep, payload in directions:
            src_str = f"{src_ep[0]}:{src_ep[1]}"
            dst_str = f"{dst_ep[0]}:{dst_ep[1]}"

            # Check SSHv2 banner / KEXINIT
            ssh_parsed = _parse_ssh_stream(payload)
            if ssh_parsed is not None and (ssh_parsed["kex"] or ssh_parsed["banner"]):
                # Prefer server side (port 22 or lower port) or emit any stream carrying KEXINIT
                if ssh_parsed["kex"]:
                    kex = tuple(ssh_parsed["kex"])
                    pq_kex = tuple(a for a in kex if is_pq_ssh_kex(a))
                    sflow = PcapSSHFlow(
                        endpoint=src_str,
                        peer=dst_str,
                        banner=ssh_parsed["banner"],
                        kex_algorithms=kex,
                        host_key_algorithms=tuple(ssh_parsed["host_keys"]),
                        ciphers=tuple(ssh_parsed["ciphers"]),
                        macs=tuple(ssh_parsed["macs"]),
                        pq_kex_supported=bool(pq_kex),
                        pq_kex_algorithms=pq_kex,
                        mlkem_kex_algorithms=tuple(a for a in kex if is_mlkem_ssh_kex(a)),
                        pq_kex_family=next(
                            (f for f in ("ml-kem", "sntrup", "kyber-draft")
                             if f in {ssh_kex_pq_family(a) for a in pq_kex}),
                            None,
                        ),
                    )
                    ssh_flows.append(sflow)
                    discoveries.extend(_discoveries_from_ssh_flow(sflow, location))
                continue

            # Check TLS handshake records
            hs_msgs = _iter_tls_handshake_messages(payload)
            for hs_type, hs_body in hs_msgs:
                if hs_type == _TLS_HS_CLIENT_HELLO and ch_info is None:
                    ch_info = _parse_client_hello(hs_body)
                    client_ep = src_str
                    server_ep = dst_str
                elif hs_type == _TLS_HS_SERVER_HELLO:
                    parsed_sh = _parse_server_hello(hs_body)
                    if not parsed_sh.get("is_hrr") or sh_info is None:
                        sh_info = parsed_sh
                        if server_ep is None:
                            server_ep = src_str
                            client_ep = dst_str
                elif hs_type == _TLS_HS_CERTIFICATE and not cert_info:
                    cert_info = _parse_certificate_message(hs_body)

        if ch_info is not None or sh_info is not None:
            offered = tuple(ch_info["groups"]) if ch_info else ()
            selected_grp = sh_info["selected_group"] if sh_info else None
            tls_ver = (
                (sh_info["tls_version"] if sh_info else None)
                or (ch_info["versions"][0] if (ch_info and ch_info["versions"]) else None)
            )
            tflow = PcapTLSFlow(
                client=client_ep or "unknown",
                server=server_ep or "unknown",
                sni=ch_info["sni"] if ch_info else None,
                tls_version=tls_ver,
                cipher_suite=sh_info["cipher_suite_name"] if sh_info else None,
                offered_groups=offered,
                selected_group=selected_grp,
                hybrid_pqc_offered=any(is_hybrid_pqc_group(g) for g in offered),
                hybrid_pqc_selected=is_hybrid_pqc_group(selected_grp),
                cert_key_algorithm=cert_info.get("cert_key_algorithm"),
                cert_key_bits=cert_info.get("cert_key_bits"),
                cert_sig_hash=cert_info.get("cert_sig_hash"),
                cert_expired=bool(cert_info.get("cert_expired", False)),
            )
            tls_flows.append(tflow)
            discoveries.extend(_discoveries_from_tls_flow(tflow, location))

    return PcapAnalysisResult(
        path=location,
        capture_format=capture_format,
        packet_count=len(packets),
        tls_flows=tuple(tls_flows),
        ssh_flows=tuple(ssh_flows),
        discoveries=tuple(discoveries),
    )


def scan_pcap_file(path: str | Path) -> PcapAnalysisResult:
    """Read and passively analyze a `.pcap` or `.pcapng` capture file."""
    pcap_path = Path(path)
    if not pcap_path.is_file():
        raise FileNotFoundError(f"PCAP file not found: {path}")
    size = pcap_path.stat().st_size
    if size > MAX_PCAP_BYTES:
        raise ValueError(
            f"capture is {size / 1_000_000:.0f} MB, above the {MAX_PCAP_BYTES // 1_000_000} MB limit. "
            "Slice it first, for example: "
            f"editcap -c 200000 {pcap_path} slice.pcap"
        )
    return parse_pcap_bytes(pcap_path.read_bytes(), location=str(pcap_path))


def audit_pcap_file(
    path: str | Path,
    *,
    data_lifetime_years: float = 5.0,
    quantum_horizon_years: float | None = None,
) -> tuple[PcapAnalysisResult, AuditReport]:
    """Run passive PCAP/PCAPNG discovery and return both flow details and an AuditReport."""
    analysis = scan_pcap_file(path)
    horizon, reason = resolve_horizon(quantum_horizon_years)
    plan = build_remediation_plan(
        analysis.discoveries,
        data_lifetime_years=data_lifetime_years,
        quantum_horizon_years=horizon,
    )
    report = AuditReport(
        environment=ScanResult(python_version="pcap-offline", openssl_version=None, tls_packages=()),
        data_lifetime_years=data_lifetime_years,
        quantum_horizon_years=horizon,
        horizon_reason=reason,
        plan=plan,
        scanned_paths=(str(path),),
    )
    return (analysis, report)
