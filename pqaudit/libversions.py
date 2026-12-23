"""What a version of a cryptography library can do about quantum attacks on key exchange.

Every boundary was read in the source of the project at the release tags around it, in December
2026: the default group list of the library, and the first tag that has the hybrid groups at all.
A version says what a program could do. Whether it does is up to its settings, so an old library
is reported with low confidence.
"""

from __future__ import annotations

from dataclasses import dataclass
import re

__all__ = ["LIBRARIES", "Judgement", "judge"]

Version = tuple[int, ...]


@dataclass(frozen=True)
class Library:
    """From which version hybrid key exchange is there, and from which it is on without being asked."""

    name: str
    available: Version | None = None
    default: Version | None = None
    primitive: str = "x25519mlkem768"
    group: str = "X25519MLKEM768"
    remark: str = ""  # said about versions that have it, but not on by default


LIBRARIES: dict[str, Library] = {
    library.name: library
    for library in (
        Library("OpenSSL", (3, 5), (3, 5)),
        Library("LibreSSL", (4, 3), (4, 4)),
        Library("GnuTLS", (3, 8, 8), None, remark="only in builds with liboqs or leancrypto"),
        Library("Mbed TLS"),
        Library("AWS-LC", (1, 35, 1), (1, 68)),
        Library("Go crypto/tls", (1, 24), (1, 24)),
        Library("Go x/crypto/ssh", (0, 39), (0, 42), "mlkem768x25519-sha256", "mlkem768x25519-sha256"),
        Library("rustls", (0, 23, 22), (0, 23, 27)),
        Library("OpenSSH", (9, 9), (10, 0), "mlkem768x25519-sha256", "mlkem768x25519-sha256"),
        Library("Java", (27,), (27,)),
        Library("Bouncy Castle", (1, 79), None, "ml-kem", "ML-KEM"),
    )
}


@dataclass(frozen=True)
class Judgement:
    primitive: str
    says: str
    ready: bool


def _parse(version: str) -> Version:
    return tuple(int(part) for part in re.findall(r"\d+", version.split("-")[0].split("+")[0])[:3])


def _show(version: Version) -> str:
    return ".".join(map(str, version))


def judge(name: str, version: str, setting: str = "") -> Judgement | None:
    """Say what one version of a library does, or None for a library that is not in the table.

    Args:
        name: A key of `LIBRARIES`.
        version: The version as the program states it, such as `3.0.13` or `1.1.1w`.
        setting: What the build turned off or left out, in words that follow "but".
    """
    library = LIBRARIES.get(name)
    number = _parse(version)
    if library is None or not number:
        return None
    full = f"{name} {version}"
    if name == "Java" and number[0] == 1:  # 1.8.0 is Java 8
        number = number[1:]
    if library.available is None:
        return Judgement(
            "ecdh",
            f"{full} has no hybrid key exchange, and no release of {name} up to December 2026 has",
            False,
        )
    if number < library.available:
        first = _show(library.available)
        if name == "Go crypto/tls" and number >= (1, 23):
            return Judgement(
                "ecdh",
                f"{full} offers only the withdrawn Kyber draft. {library.group} came with {first}",
                False,
            )
        if name == "OpenSSH" and number >= (9, 0):
            return Judgement(
                "sntrup761x25519-sha512",
                f"{full} offers sntrup761 first, which is hybrid but not a NIST standard. {library.group} came with {first}",
                True,
            )
        later = (
            " Oracle brings it to 25 in October 2026 and to 21 and 17 in 2027"
            if name == "Java" and number >= (17,)
            else ""
        )
        return Judgement(
            "ecdh", f"{full} has no {library.group}, which came with {first}.{later}".rstrip("."), False
        )
    if setting:
        return Judgement("ecdh", f"{full} has {library.group}, but {setting}", False)
    if library.default is None or number < library.default:
        remark = library.remark or (
            f"offers it by default only from {_show(library.default)}"
            if library.default
            else "uses it only where a program asks"
        )
        return Judgement(
            "ml-kem" if name == "Bouncy Castle" else "ecdh",
            f"{full} has {library.group}, but {remark}",
            name == "Bouncy Castle",
        )
    bug = ""
    if name == "OpenSSL" and ((3, 5) <= number < (3, 5, 6) or (3, 6) <= number < (3, 6, 2)):
        bug = ". A server whose group list says `DEFAULT` can still pick a classical one (CVE-2026-2673, fixed in 3.5.6 and 3.6.2)"
    return Judgement(library.primitive, f"{full} offers {library.group} by default{bug}", True)
