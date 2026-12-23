"""Name the one reason a server does not give its clients hybrid key exchange.

A probe collects several signs at once: a TLS version, a refused group, a dropped message, a
version number in a banner. A person needs the first thing to fix, so this picks one cause and
one fix. The order matters. A blocked message comes first, because nothing changed on the server
helps until it gets through, and old software comes before a setting, because the setting does
not exist there.
"""

from __future__ import annotations

from dataclasses import dataclass
import re


BLOCKED = "blocked_on_the_way"
NO_TLS13 = "no_tls13"
NOT_PREFERRED = "offered_not_preferred"
TOO_OLD = "software_too_old"
NOT_OFFERED = "not_offered"
UNKNOWN = "not_determined"

# The first release with ML-KEM in the key exchange.
_OPENSSL_HYBRID = (3, 5)
_OPENSSH_MLKEM = (9, 9)

_TLS_ADVICE = {
    "Nginx": "nginx needs OpenSSL 3.5 or newer. Then run `pqaudit remediate` on its config",
    "Apache": "Apache needs OpenSSL 3.5 or newer. Then run `pqaudit remediate` on its config",
    "Caddy": "Caddy offers it by default from 2.10. Upgrade, and remove or extend any `curves` line",
    "Envoy": "Envoy offers it by default from 1.40. On an older one, list X25519MLKEM768 first in `ecdh_curves`",
    "PostgreSQL": "PostgreSQL needs version 18 with OpenSSL 3.5 or newer. Then list X25519MLKEM768 first in `ssl_groups`",
    "MySQL": "MySQL offers it by default from 26.7, built with OpenSSL 3.5 or newer (8.4.14 and 9.7.5 are planned to "
    "bring it too). Upgrade, and add it to `tls_kex` if that is set",
    "AWS CloudFront": "CloudFront offers it on every security policy, for viewers that use TLS 1.3",
}
_ANY_SERVER = "list X25519MLKEM768 first in the server's group list, once its TLS library knows it (OpenSSL 3.5 or newer)"


@dataclass(frozen=True)
class HybridGap:
    """Why a server gave no hybrid key exchange, and what to do about it."""

    code: str
    cause: str
    fix: str

    def to_dict(self) -> dict[str, str]:
        return {"code": self.code, "cause": self.cause, "fix": self.fix}

    def __str__(self) -> str:
        return f"{self.cause}. Fix: {self.fix}."


def _version(text: str | None, pattern: str) -> tuple[int, int] | None:
    found = re.search(pattern, text or "", re.IGNORECASE)
    return (int(found[1]), int(found[2])) if found else None


def tls_gap(
    *,
    protocol: str | None,
    hybrid: bool,
    blocked: bool,
    supported_group: str | None,
    determined: bool,
    server: str | None = None,
    software: str | None = None,
) -> HybridGap | None:
    """Pick the cause for a TLS server, or None when it negotiated a post-quantum group."""
    if hybrid:
        return None
    if blocked:
        return HybridGap(
            BLOCKED,
            "Something between here and the server drops the longer first message that hybrid key exchange needs. "
            "The same server answers a shorter one",
            "look at the firewall, load balancer or TLS inspection in front of it for a limit on the size of a "
            "ClientHello, which now takes two packets, and probe again from inside that network",
        )
    if supported_group:
        return HybridGap(
            NOT_PREFERRED,
            f"The server supports {supported_group}, and still picks a classical group for a client that offers both",
            f"put {supported_group} first in the server's group list, and make the server's order count",
        )
    if protocol and "1.3" not in protocol:
        return HybridGap(
            NO_TLS13,
            f"The server answered with {protocol}, and hybrid key exchange exists only in TLS 1.3",
            "turn on TLS 1.3 first, then the hybrid group",
        )
    library = _version(software, r"\bOpenSSL/(\d+)\.(\d+)")
    if library and library < _OPENSSL_HYBRID:
        return HybridGap(
            TOO_OLD,
            f"The server says it runs OpenSSL {library[0]}.{library[1]}, and hybrid ML-KEM came with OpenSSL 3.5",
            "move the server to a build with OpenSSL 3.5 or newer, then list X25519MLKEM768 first in its config",
        )
    if not determined:
        return HybridGap(
            UNKNOWN,
            "The probe could not tell whether the server knows a hybrid group",
            "probe it again, and from another network if the answer stays the same",
        )
    return HybridGap(
        NOT_OFFERED,
        "The server speaks TLS 1.3 and turned down every hybrid group",
        _TLS_ADVICE.get(server or "", _ANY_SERVER),
    )


def ssh_gap(*, banner: str | None, mlkem: bool, post_quantum: tuple[str, ...]) -> HybridGap | None:
    """Pick the cause for an SSH server, or None when it offers ML-KEM."""
    if mlkem:
        return None
    has = f"offers {post_quantum[0]}, which is post-quantum but not a NIST standard, and no ML-KEM" if post_quantum else (
        "offers only classical key exchange"
    )
    version = _version(banner, r"OpenSSH_(?:for_Windows_)?(\d+)\.(\d+)")
    if version and version < _OPENSSH_MLKEM:
        interim = ""
        if not post_quantum and version >= (8, 5):
            interim = ". Until then, `KexAlgorithms ^sntrup761x25519-sha512@openssh.com` works on this version"
        return HybridGap(
            TOO_OLD,
            f"The server {has}. It runs OpenSSH {version[0]}.{version[1]}, and ML-KEM came with 9.9",
            f"upgrade to OpenSSH 9.9 or newer{interim}",
        )
    if version:
        return HybridGap(
            NOT_OFFERED,
            f"The server {has}, although OpenSSH {version[0]}.{version[1]} knows it, so its config leaves it out",
            "add `KexAlgorithms ^mlkem768x25519-sha256` to sshd_config, before any Match line",
        )
    return HybridGap(
        NOT_OFFERED,
        f"The server {has}",
        "turn on mlkem768x25519-sha256 in the SSH server, or move to a version that has it",
    )
