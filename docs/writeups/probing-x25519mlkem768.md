# Probing for X25519MLKEM768 without an ML-KEM implementation

A practical problem with auditing post-quantum TLS: the tool doing the auditing
usually cannot speak the thing it is auditing for.

## The problem

To find out whether a server supports hybrid post-quantum key exchange, a client
has to offer the group and see what comes back. The group is `X25519MLKEM768`,
IANA codepoint `0x11ec`, which pairs ML-KEM-768 (FIPS 203) with classical X25519
so that a break of either one alone is survivable.

Python's `ssl` module will only offer that group if CPython was compiled against
OpenSSL 3.5 or newer. There is no pure-Python fallback and no flag to force it.
The Python shipped on macOS commonly links LibreSSL, which does not implement
the group at all, so it is not a question of waiting for an upgrade.

A scanner built on the standard library therefore looks impossible, and a
scanner that leans on the host's OpenSSL produces results that say more about
the machine it ran on than the server it probed. For an auditing tool the second
failure is the worse one: a silent false negative that varies by laptop.

## The observation that makes it tractable

Completing a hybrid handshake requires an ML-KEM implementation. Finding out
whether the server *supports* one does not.

In TLS 1.3 the server announces its chosen group in the `ServerHello`, or
demands a different one in a `HelloRetryRequest`. Both arrive before any key
agreement has to succeed. If the only question is which group the server
selected, the handshake can be abandoned the moment that first flight is parsed.

That turns "implement ML-KEM-768" into "emit a syntactically valid `ClientHello`
and read one record back".

## Building the ClientHello

The record is assembled with `struct.pack` and nothing else. Two extensions
matter.

**supported_groups (`0x000a`)** lists the hybrid groups ahead of the classical
ones, so a server supporting both will pick a hybrid.

**key_share (`0x0033`)** is where the real constraint lives. A key share for
`X25519MLKEM768` is an ML-KEM-768 encapsulation key concatenated with an X25519
public key. The encapsulation key is 1152 bytes of packed polynomial
coefficients followed by a 32-byte seed, and those coefficients must be less
than `q = 3329` or a strict server rejects the extension as malformed.

Zero satisfies that constraint:

```python
# X25519MLKEM768 = ML-KEM-768 ek (1152 bytes of coefficients < q) || 32-byte seed || X25519 pub
mlkem768_ek = (b"\x00" * 1152) + os.urandom(32)
hybrid_share = mlkem768_ek + x25519_pub
shares.append(struct.pack("!HH", 0x11EC, len(hybrid_share)) + hybrid_share)
```

That is a well-formed key share which is useless for deriving a secret, and
useless is sufficient. The server parses it, selects a group, and says so. The
handshake then dies with the answer already in hand.

A classical X25519 share goes alongside it, so a server with no post-quantum
support still has something to select and responds normally, instead of failing
in a way that cannot be distinguished between "does not support it" and "did not
understand the message".

## Reading the answer

One record is read off a raw socket and parsed for the selected group. Three
outcomes matter:

- a hybrid group in the `ServerHello`: support confirmed on the wire
- a classical group: the server chose not to use post-quantum
- nothing at all

The third deserves attention. An ML-KEM key share pushes the `ClientHello` past
roughly 1.4 KB, enough to split it across TCP segments. Middleboxes that assume
a `ClientHello` arrives in one segment, or that pattern-match on its contents,
sometimes drop it silently. A timeout or reset is therefore not an absence of
evidence; it is evidence of a different problem, namely a network path that will
break for real post-quantum clients. It is recorded distinctly rather than
folded into "no support".

## What it buys

The probe is independent of the local TLS stack by construction. The same code
gives the same answer on a host with OpenSSL 3.5, on one with OpenSSL 1.1, and
on a Mac with LibreSSL, because none of them participate. It also means the
scanner needs no third-party packages, which for a tool people are asked to
point at their own infrastructure is worth more than the convenience of a
library.

The same reasoning covers SSH: send a `KEXINIT`, read the server's algorithm
list, look for `mlkem768x25519-sha256` (OpenSSH 9.9 and later, default since
10.0) and `sntrup761x25519-sha512@openssh.com` (default since OpenSSH 9.0). No
key exchange happens there either.

## Caveats

This reports what a server will negotiate *with this particular ClientHello*. A
server may support a group it did not select, through preference ordering or
because the classical share was the easier choice. Reporting the negotiated
outcome rather than the full supported set is deliberate: what the server does
with a real client is what determines exposure.

The code is in [`pqaudit/tls.py`](https://github.com/techwithshadab/pqaudit/blob/main/pqaudit/tls.py)
and [`pqaudit/ssh.py`](https://github.com/techwithshadab/pqaudit/blob/main/pqaudit/ssh.py),
Apache-2.0. Results across a set of public endpoints are published on the
[live leaderboard](../leaderboard/index.md).
