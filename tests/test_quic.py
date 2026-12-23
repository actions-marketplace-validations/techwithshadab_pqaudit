"""QUIC: the published test vectors, and a scripted server for everything that can go wrong."""

from __future__ import annotations

from collections.abc import Callable
import socket
import struct
import threading
import time

import pytest

from pqaudit import quic, tls


def test_aes_and_gcm_vectors():
    aes = quic._Aes128(bytes(range(16)))
    assert (
        aes.block(bytes.fromhex("00112233445566778899aabbccddeeff")).hex()
        == "69c4e0d86a7b0430d8cdb78070b4c55a"
    )  # FIPS 197
    key = quic._Aes128(
        bytes.fromhex("feffe9928665731c6d6a8f9467308308")
    )  # the GCM specification, test case 4
    plain = bytes.fromhex(
        "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
        "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39"
    )
    extra = bytes.fromhex("feedfacedeadbeeffeedfacedeadbeefabaddad2")
    nonce = bytes.fromhex("cafebabefacedbaddecaf888")
    cipher, tag = quic._gcm(key, nonce, plain, extra, sealed=False)
    assert tag.hex() == "5bc94fbc3221a5db94fae95ae7121a47"
    assert quic._gcm(key, nonce, cipher, extra, sealed=True) == (plain, tag)


def test_rfc_9001_appendix_a():
    connection = bytes.fromhex("8394c8f03e515708")
    client = quic.initial_secret(connection, "client")
    assert client.hex() == "c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea"
    assert quic._expand(client, "quic key", 16).hex() == "1f369613dd76d5467730efcbe3b1a22d"
    assert quic._expand(client, "quic iv", 12).hex() == "fa044b2f42a3fd3b46fb255c"
    assert quic._expand(client, "quic hp", 16).hex() == "9f50449e04a0e810283a1e9933adedd2"
    # A.3: the server's whole first packet.
    packet = bytes.fromhex(
        "cf000000010008f067a5502a4262b5004075c0d95a482cd0991cd25b0aac406a5816b6394100f37a1c69797554780bb3"
        "8cc5a99f5ede4cf73c3ec2493a1839b3dbcba3f6ea46c5b7684df3548e7ddeb9c3bf9c73cc3f3bded74b562bfb19fb84"
        "022f8ef4cdd93795d77d06edbb7aaf2f58891850abbdca3d20398c276456cbc42158407dd074ee"
    )
    read = list(quic.open_packets(packet, quic._keys(connection, "server")))
    assert len(read) == 1 and read[0].source.hex() == "f067a5502a4262b5"
    pieces, closed = quic._read_frames(read[0].frames)
    assert closed is None and pieces[0][0] == 0 and pieces[0][1][:4].hex() == "02000056"


def server_hello(group: int, share: int = 32) -> bytes:
    extensions = (
        struct.pack("!HHH", 0x2B, 2, 0x0304)
        + struct.pack("!HHHH", 0x33, 4 + share, group, share)
        + bytes(share)
    )
    body = (
        b"\x03\x03"
        + bytes(32)
        + b"\0"
        + struct.pack("!HB", 0x1301, 0)
        + struct.pack("!H", len(extensions))
        + extensions
    )
    return b"\x02" + len(body).to_bytes(3, "big") + body


class Server:
    """Answers each client connection with what a script returns for its ClientHello."""

    def __init__(self, script: Callable[[Server, bytes, bytes, bytes, bytes], list[bytes]]) -> None:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.hellos: dict[bytes, dict[int, bytes]] = {}
        self.sizes: list[int] = []
        self.closed = 0
        self.script = script
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self) -> None:
        while True:
            datagram, client = self.sock.recvfrom(2000)
            target = datagram[6 : 6 + datagram[5]]
            if target == b"SERVERID":  # the keys stay those of the first packet
                target = next(reversed(self.hellos))
            for packet in quic.open_packets(datagram, quic._keys(target, "client")):
                pieces, closed = quic._read_frames(packet.frames)
                if closed is not None:
                    self.closed += 1
                    continue
                self.sizes.append(len(datagram))
                self.hellos.setdefault(target, {}).update(pieces)
                hello = quic._first_message(self.hellos[target])
                if hello:
                    for reply in self.script(self, target, packet.source, hello, self.token(datagram)):
                        self.sock.sendto(reply, client)

    @staticmethod
    def token(datagram: bytes) -> bytes:
        at = 6 + datagram[5]
        at += 1 + datagram[at]
        size, at = quic._read_number(datagram, at)
        return datagram[at : at + size]

    @staticmethod
    def seal(target: bytes, client: bytes, *frames: bytes) -> bytes:
        return quic.seal_initial(quic._keys(target, "server"), client, b"SERVERID", b"", 0, b"".join(frames))


def crypto(message: bytes, at: int = 0) -> bytes:
    return b"\x06" + quic._number(at) + quic._number(len(message)) + message


def offers(hello: bytes, group: int) -> bool:
    return struct.pack("!H", group) in hello[40:400]


def probe(script, timeout: float = 2.0):
    server = Server(script)
    return server, tls.probe_tls_endpoint("127.0.0.1", server.port, timeout=timeout, starttls="h3")


def test_a_server_that_picks_hybrid():
    def script(server, target, client, hello, token):
        answer = server_hello(0x11EC, 1120)
        acknowledged = b"\x02\x05\x00\x00\x00"
        # Out of order, over two datagrams, beside a packet for a later stage of the handshake.
        later = (
            b"\xe0\0\0\0\1" + bytes([len(client)]) + client + b"\x08SERVERID" + quic._number(30) + bytes(30)
        )
        return [
            server.seal(target, client, acknowledged, crypto(answer[700:], 700)),
            server.seal(target, client, crypto(answer[:700])) + later,
        ]

    server, result = probe(script)
    assert result.error is None and result.negotiated_group == "X25519MLKEM768"
    assert (result.protocol, result.cipher_name, result.pq_status) == (
        "TLSv1.3",
        "TLS_AES_128_GCM_SHA256",
        "negotiated",
    )
    assert server.sizes == [1200, 1200]  # both full: a server ignores shorter first datagrams
    time.sleep(0.1)
    assert server.closed == 1
    assert [i.location for i in tls.discoveries_from_tls_probe(result)][0] == f"h3://127.0.0.1:{server.port}"


def test_a_server_that_can_but_does_not():
    def script(server, target, client, hello, token):
        return [
            server.seal(target, client, crypto(server_hello(0x001D if offers(hello, 0x001D) else 0x11EC)))
        ]

    _, result = probe(script)
    assert (result.negotiated_group, result.pq_group_supported) == ("X25519", "X25519MLKEM768")


def test_a_server_that_refuses_hybrid():
    def script(server, target, client, hello, token):
        if offers(hello, 0x001D):
            return [server.seal(target, client, crypto(server_hello(0x001D)))]
        return [server.seal(target, client, b"\x1c" + quic._number(0x128) + b"\x06\x00")]

    _, result = probe(script)
    assert (result.negotiated_group, result.pq_status) == ("X25519", "not_found")


def test_a_server_that_checks_the_address_first():
    seen: list[bytes] = []

    def script(server, target, client, hello, token):
        seen.append(token)
        if not token:
            retry = b"\xf0\0\0\0\1" + bytes([len(client)]) + client + b"\x04NEW!" + b"a token" + bytes(16)
            return [retry]
        assert target == b"NEW!"
        return [server.seal(target, client, crypto(server_hello(0x11EC)))]

    _, result = probe(script)
    assert result.negotiated_group == "X25519MLKEM768" and seen == [b"", b"a token"]


def test_lost_datagrams_are_sent_again():
    count = [0]

    def script(server, target, client, hello, token):
        count[0] += 1
        return [] if count[0] == 1 else [server.seal(target, client, crypto(server_hello(0x11EC)))]

    _, result = probe(script, timeout=1.5)
    assert result.negotiated_group == "X25519MLKEM768"


def test_a_network_that_drops_the_long_hello():
    def script(server, target, client, hello, token):
        return [] if len(hello) > 1000 else [server.seal(target, client, crypto(server_hello(0x001D)))]

    _, result = probe(script, timeout=0.4)
    assert result.pq_status == "blocked" and result.middlebox_intolerance


@pytest.mark.parametrize(
    ("reply", "says"),
    [
        (lambda s, t, c: [], "no answer over QUIC"),
        (
            lambda s, t, c: [b"\x80\0\0\0\0" + bytes([len(c)]) + c + b"\0" + b"\x6b\x33\x43\xcf"],
            "only 6b3343cf",
        ),
        (lambda s, t, c: [s.seal(t, c, b"\x1c\x02\x00\x00")], "error 0x2"),
        (lambda s, t, c: [s.seal(t, c, crypto(server_hello(0x11EC, 900)[:300]))], "not complete"),
        (lambda s, t, c: [s.seal(t, b"SOMEBODY", crypto(server_hello(0x11EC)))], "no answer over QUIC"),
        (lambda s, t, c: [s.seal(b"wrong id", c, crypto(server_hello(0x11EC)))], "no answer over QUIC"),
        (
            lambda s, t, c: [
                b"",
                b"\xff" * 1200,
                b"\xc0\0\0\0\1",
                b"\xc0\0\0\0\1\x08" + c + b"\0\0\x7f\xff",
                b"\x40" * 50,
            ],
            "no answer over QUIC",
        ),
    ],
    ids=["silent", "other-version", "refused", "cut-off", "not-for-us", "wrong-keys", "garbage"],
)
def test_answers_that_are_no_answer(reply, says):
    _, result = probe(lambda s, t, c, hello, token: reply(s, t, c), timeout=0.4)
    assert says in (result.error or "")
    assert tls.discoveries_from_tls_probe(result) == ()


def test_a_port_where_nothing_listens():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    result = tls.probe_tls_endpoint("127.0.0.1", port, timeout=0.5, starttls="h3")
    assert "nothing listens" in (result.error or "") or "no answer" in (result.error or "")


def test_a_flood_of_answers_ends_on_time():
    def script(server, target, client, hello, token):
        return [server.seal(target, client, b"\x01" * 1000)] * 400

    started = time.perf_counter()
    _, result = probe(script, timeout=0.5)
    assert "not complete" in (result.error or "") and time.perf_counter() - started < 4


@pytest.mark.parametrize(
    ("target", "expected"),
    [
        ("h3://a.example", ("a.example", 443, "h3")),
        ("quic://a.example:8443", ("a.example", 8443, "h3")),
        ("doq://dns.example", ("dns.example", 853, "doq")),
    ],
)
def test_targets(target, expected):
    assert tls.parse_endpoint_target(target) == expected
