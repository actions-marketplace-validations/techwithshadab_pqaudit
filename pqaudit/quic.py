"""Send one TLS ClientHello over QUIC and read the answer, for HTTP/3 and DNS over QUIC.

Only the first exchange of a QUIC version 1 connection (RFC 9000) is spoken: enough to see which
key exchange a server picks. The first packets are encrypted with keys that anyone can derive
from the packet itself (RFC 9001, section 5.2), so the AES here protects nothing and guards no
secret. It is written in plain Python because the standard library has no AES, and it must never
be used for anything else.
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass
import hashlib
import hmac
import os
import socket
import struct
import time


__all__ = ["QuicAnswer", "exchange_hello", "transport_parameters"]

_VERSION = 1
_SALT = bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a")
_DATAGRAM = 1200  # what a client's first datagrams have to be at least, and always fits
_MAX_HELLO = 65_536
_INITIAL, _RETRY = 0, 3


# -- AES-128 in the two modes QUIC uses for its first packets ----------------------------------


def _make_sbox() -> bytes:
    box = bytearray(256)
    p = q = 1
    while True:
        p = p ^ ((p << 1) & 0xFF) ^ (0x1B if p & 0x80 else 0)
        q ^= q << 1
        q ^= q << 2
        q ^= q << 4
        q &= 0xFF
        if q & 0x80:
            q ^= 0x09
        turned = q ^ (q << 1 | q >> 7) ^ (q << 2 | q >> 6) ^ (q << 3 | q >> 5) ^ (q << 4 | q >> 4)
        box[p] = (turned & 0xFF) ^ 0x63
        if p == 1:
            break
    box[0] = 0x63
    return bytes(box)


_SBOX = _make_sbox()
_DOUBLE = bytes(((i << 1) ^ (0x1B if i & 0x80 else 0)) & 0xFF for i in range(256))
_SHIFT = (0, 5, 10, 15, 4, 9, 14, 3, 8, 13, 2, 7, 12, 1, 6, 11)


class _Aes128:
    def __init__(self, key: bytes) -> None:
        words = [key[i : i + 4] for i in range(0, 16, 4)]
        constant = 1
        for i in range(4, 44):
            last = words[-1]
            if i % 4 == 0:
                last = bytes(_SBOX[b] for b in last[1:] + last[:1])
                last = bytes([last[0] ^ constant]) + last[1:]
                constant = _DOUBLE[constant]
            words.append(bytes(a ^ b for a, b in zip(words[i - 4], last)))
        self._rounds = [b"".join(words[i : i + 4]) for i in range(0, 44, 4)]

    def block(self, data: bytes) -> bytes:
        state = [a ^ b for a, b in zip(data, self._rounds[0])]
        for number in range(1, 11):
            state = [_SBOX[state[i]] for i in _SHIFT]
            if number < 10:
                mixed: list[int] = []
                for column in range(0, 16, 4):
                    a, b, c, d = state[column : column + 4]
                    every = a ^ b ^ c ^ d
                    mixed += [
                        a ^ every ^ _DOUBLE[a ^ b],
                        b ^ every ^ _DOUBLE[b ^ c],
                        c ^ every ^ _DOUBLE[c ^ d],
                        d ^ every ^ _DOUBLE[d ^ a],
                    ]
                state = mixed
            state = [a ^ b for a, b in zip(state, self._rounds[number])]
        return bytes(state)


def _multiply(x: int, y: int) -> int:
    product = 0
    for bit in range(127, -1, -1):
        if x >> bit & 1:
            product ^= y
        y = y >> 1 ^ (0xE1 << 120 if y & 1 else 0)
    return product


def _gcm(aes: _Aes128, nonce: bytes, data: bytes, extra: bytes, *, sealed: bool) -> tuple[bytes, bytes]:
    """Turn plain text into cipher text or back, and return it with the tag of the cipher text."""
    out = bytearray()
    for start in range(0, len(data), 16):
        stream = aes.block(nonce + struct.pack("!I", start // 16 + 2))
        out += bytes(a ^ b for a, b in zip(data[start : start + 16], stream))
    cipher = data if sealed else bytes(out)
    point = int.from_bytes(aes.block(bytes(16)), "big")
    total = 0
    for part in (extra, cipher, struct.pack("!QQ", len(extra) * 8, len(cipher) * 8)):
        for start in range(0, len(part), 16):
            block = part[start : start + 16].ljust(16, b"\0")
            total = _multiply(total ^ int.from_bytes(block, "big"), point)
    tag = total ^ int.from_bytes(aes.block(nonce + b"\0\0\0\1"), "big")
    return bytes(out), tag.to_bytes(16, "big")


# -- keys --------------------------------------------------------------------------------------


@dataclass(frozen=True)
class _Keys:
    key: _Aes128
    iv: bytes
    header: _Aes128


def _expand(secret: bytes, label: str, size: int) -> bytes:
    name = b"tls13 " + label.encode()
    info = struct.pack("!HB", size, len(name)) + name + b"\0"
    return hmac.new(secret, info + b"\1", hashlib.sha256).digest()[:size]


def initial_secret(connection_id: bytes, side: str) -> bytes:
    shared = hmac.new(_SALT, connection_id, hashlib.sha256).digest()
    return _expand(shared, f"{side} in", 32)


def _keys(connection_id: bytes, side: str) -> _Keys:
    secret = initial_secret(connection_id, side)
    return _Keys(
        _Aes128(_expand(secret, "quic key", 16)),
        _expand(secret, "quic iv", 12),
        _Aes128(_expand(secret, "quic hp", 16)),
    )


def _nonce(iv: bytes, number: int) -> bytes:
    return bytes(a ^ b for a, b in zip(iv, number.to_bytes(12, "big")))


# -- packets -----------------------------------------------------------------------------------


def _number(value: int) -> bytes:
    """QUIC's variable-length integer."""
    for size, mark in ((1, 0), (2, 1), (4, 2), (8, 3)):
        if value < 1 << (size * 8 - 2):
            return (value | mark << (size * 8 - 2)).to_bytes(size, "big")
    raise ValueError("number too large for QUIC")


def _read_number(data: bytes, at: int) -> tuple[int, int]:
    size = 1 << (data[at] >> 6)
    if at + size > len(data):
        raise IndexError
    return int.from_bytes(data[at : at + size], "big") & (1 << (size * 8 - 2)) - 1, at + size


def transport_parameters(source_id: bytes) -> bytes:
    """What a client has to tell a server about its side of the connection (RFC 9000, section 18)."""
    values = [(0x01, _number(10_000)), (0x03, _number(1472)), (0x04, _number(65_536)), (0x05, _number(65_536))]
    values += [(0x06, _number(65_536)), (0x07, _number(65_536)), (0x08, _number(4)), (0x09, _number(4)), (0x0F, source_id)]
    return b"".join(_number(name) + _number(len(value)) + value for name, value in values)


def seal_initial(keys: _Keys, target: bytes, source: bytes, token: bytes, number: int, frames: bytes) -> bytes:
    """Build one encrypted Initial packet with a 4-byte packet number."""
    header = b"\xc3" + struct.pack("!I", _VERSION) + bytes([len(target)]) + target + bytes([len(source)]) + source
    header += _number(len(token)) + token + (4 + len(frames) + 16 | 0x4000).to_bytes(2, "big")
    header += number.to_bytes(4, "big")
    body, tag = _gcm(keys.key, _nonce(keys.iv, number), frames, header, sealed=False)
    packet = bytearray(header + body + tag)
    at = len(header) - 4
    mask = keys.header.block(bytes(packet[at + 4 : at + 20]))
    packet[0] ^= mask[0] & 0x0F
    for i in range(4):
        packet[at + i] ^= mask[1 + i]
    return bytes(packet)


@dataclass(frozen=True)
class _Packet:
    kind: int
    version: int
    target: bytes
    source: bytes
    token: bytes
    frames: bytes


def open_packets(datagram: bytes, keys: _Keys) -> Iterator[_Packet]:
    """Read the packets in a datagram that can be read: Initial, Retry and Version Negotiation."""
    start = 0
    while start + 7 < len(datagram) and datagram[start] & 0x80:
        packet = datagram[start:]
        try:
            version = int.from_bytes(packet[1:5], "big")
            at = 6 + packet[5]
            target = packet[6:at]
            source = packet[at + 1 : at + 1 + packet[at]]
            at += 1 + packet[at]
            kind = packet[0] >> 4 & 3
            if version == 0:
                yield _Packet(-1, 0, target, source, b"", packet[at:])
                return
            if version != _VERSION:
                return
            if kind == _RETRY:
                yield _Packet(_RETRY, version, target, source, packet[at:-16], b"")
                return
            if kind == _INITIAL:
                size, at = _read_number(packet, at)
                at += size
            size, at = _read_number(packet, at)
            end = at + size
            if end > len(packet) or size < 20:
                return
            if kind == _INITIAL:
                frames = _open_initial(packet[:end], at, keys)
                if frames is not None:
                    yield _Packet(_INITIAL, version, target, source, b"", frames)
        except IndexError:
            return
        start += end


def _open_initial(packet: bytes, at: int, keys: _Keys) -> bytes | None:
    mask = keys.header.block(packet[at + 4 : at + 20])
    first = packet[0] ^ mask[0] & 0x0F
    size = (first & 3) + 1
    number = bytes(a ^ b for a, b in zip(packet[at : at + size], mask[1:]))
    header = bytes([first]) + packet[1:at] + number
    body, tag = packet[at + size : -16], packet[-16:]
    plain, wanted = _gcm(keys.key, _nonce(keys.iv, int.from_bytes(number, "big")), body, header, sealed=True)
    return plain if hmac.compare_digest(tag, wanted) else None


def _read_frames(frames: bytes) -> tuple[list[tuple[int, bytes]], int | None]:
    """Return the pieces of the TLS stream in a packet, and the error it closes with, if any."""
    pieces: list[tuple[int, bytes]] = []
    at = 0
    try:
        while at < len(frames):
            kind = frames[at]
            at += 1
            if kind in (0x00, 0x01):  # padding, ping
                continue
            if kind in (0x02, 0x03):  # acknowledgement
                _, at = _read_number(frames, at)
                _, at = _read_number(frames, at)
                ranges, at = _read_number(frames, at)
                for _ in range(1 + 2 * min(ranges, 1000) + (3 if kind == 0x03 else 0)):
                    _, at = _read_number(frames, at)
            elif kind == 0x06:  # a piece of the TLS stream
                offset, at = _read_number(frames, at)
                size, at = _read_number(frames, at)
                pieces.append((offset, frames[at : at + size]))
                at += size
            elif kind in (0x1C, 0x1D):
                return pieces, _read_number(frames, at)[0]
            else:
                break
    except IndexError:
        pass
    return pieces, None


# -- the exchange ------------------------------------------------------------------------------


@dataclass(frozen=True)
class QuicAnswer:
    """What came back: the server's first TLS message, an alert, or why there is neither."""

    message: bytes = b""
    alert: int | None = None
    silent: bool = False
    error: str = ""


def _connect(host: str, port: int, addresses: tuple[str, ...] | None) -> socket.socket:
    last: OSError | None = None
    for target in addresses or (host,):
        for family, kind, protocol, _, address in socket.getaddrinfo(target, port, type=socket.SOCK_DGRAM):
            sock = socket.socket(family, kind, protocol)
            try:
                sock.connect(address)
                return sock
            except OSError as exc:
                last = exc
                sock.close()
    raise last or OSError(f"no address to connect to for {host}")


def exchange_hello(
    host: str, port: int, timeout: float, hello: bytes, source: bytes, addresses: tuple[str, ...] | None = None
) -> QuicAnswer:
    """Send a TLS handshake message over QUIC and return the first message that comes back.

    Args:
        hello: The ClientHello, without a TLS record around it.
        source: The connection id that `transport_parameters` was given.
    """
    try:
        sock = _connect(host, port, addresses)
    except OSError as exc:
        return QuicAnswer(error=str(exc) or type(exc).__name__)
    with sock:
        try:
            return _exchange(sock, timeout, hello, source)
        except ConnectionRefusedError:
            return QuicAnswer(error=f"nothing listens on UDP port {port}")
        except OSError as exc:
            return QuicAnswer(error=str(exc) or type(exc).__name__)


def _exchange(sock: socket.socket, timeout: float, hello: bytes, source: bytes) -> QuicAnswer:
    end = time.monotonic() + timeout
    target, token = os.urandom(8), b""
    server = _keys(target, "server")
    stream: dict[int, bytes] = {}
    sent = 0

    def send() -> None:
        """Send the hello from its beginning, in as many full datagrams as it takes."""
        nonlocal sent
        room = _DATAGRAM - (1 + 4 + 1 + len(target) + 1 + len(source) + len(_number(len(token))) + len(token) + 2 + 4 + 16)
        client = _keys(original, "client")
        at = 0
        while at < len(hello):
            piece = hello[at : at + room - 9]
            frame = b"\x06" + _number(at) + _number(len(piece)) + piece
            sock.send(seal_initial(client, target, source, token, sent, frame.ljust(room, b"\0")))
            at += len(piece)
            sent += 1

    original = target
    send()
    again = time.monotonic() + min(1.0, timeout / 3)  # datagrams get lost, so it is sent twice
    resent = retried = heard = False
    while (now := time.monotonic()) < end:
        if not resent and not heard and now >= again:
            resent = True
            send()
        sock.settimeout(max(0.01, min(end, end if resent or heard else again) - now))
        try:
            datagram = sock.recv(65_535)
        except TimeoutError:
            continue
        for packet in open_packets(datagram, server):
            if packet.target != source:
                continue
            if packet.kind == -1:
                known = {packet.frames[i : i + 4].hex() for i in range(0, min(len(packet.frames), 64), 4)}
                return QuicAnswer(error=f"the server does not speak QUIC version 1, only {', '.join(sorted(known))}")
            if packet.kind == _RETRY:
                if not retried and not heard and packet.token:
                    # The server wants to see the address answer before it does any work.
                    retried, target, token = True, packet.source, packet.token
                    original = target
                    server = _keys(target, "server")
                    send()
                continue
            heard = True
            pieces, closed = _read_frames(packet.frames)
            for offset, piece in pieces:
                if offset + len(piece) <= _MAX_HELLO and len(piece) > len(stream.get(offset, b"")):
                    stream[offset] = piece
            message = _first_message(stream)
            if message:
                _close(sock, original, packet.source, source, token, sent)
                return QuicAnswer(message)
            if closed is not None:
                if 0x100 <= closed <= 0x1FF:
                    return QuicAnswer(alert=closed - 0x100)
                return QuicAnswer(error=f"the server closed the QUIC connection with error {closed:#x}")
    if heard:
        return QuicAnswer(error="the server's answer over QUIC was not complete")
    return QuicAnswer(silent=True, error="no answer over QUIC (UDP may be blocked, or the server has no HTTP/3)")


def _first_message(stream: dict[int, bytes]) -> bytes:
    """Put the pieces together, and return the first TLS message once all of it is there."""
    joined = bytearray()
    for offset in sorted(stream):
        if offset > len(joined):
            break
        joined += stream[offset][len(joined) - offset :]
    size = 4 + int.from_bytes(joined[1:4], "big") if len(joined) >= 4 else 0
    return bytes(joined[:size]) if 0 < size <= len(joined) else b""


def _close(sock: socket.socket, original: bytes, target: bytes, source: bytes, token: bytes, number: int) -> None:
    """Tell the server that this is all, so that it does not keep the connection open."""
    try:
        frames = b"\x1c\x00\x00\x00".ljust(1100, b"\0")
        sock.send(seal_initial(_keys(original, "client"), target, source, token, number, frames))
    except OSError:
        pass
