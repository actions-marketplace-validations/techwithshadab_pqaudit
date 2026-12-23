"""Read IPsec connections from strongSwan and Libreswan configs.

Two formats are read: `swanctl.conf`, with nested sections, and `ipsec.conf`, with `conn`
sections, which both programs use. What counts for a recorded tunnel is the key exchange of the
IKE connection, since every tunnel key comes from it:

- ML-KEM is an additional key exchange (RFC 9370), after a classical one: `x25519-ke1_mlkem768`
  in strongSwan 6.0 and newer, `dh31;addke1=ml_kem_768` in Libreswan 5.4 and newer.
- ML-KEM in the ESP proposals alone protects a tunnel only after its first rekey.
- IKEv1 cannot do it at all.
- A preshared key made for this (PPK, RFC 8784) protects a tunnel too, when it is required.

Secrets are never read: only the settings named in this file are looked at.
"""

from __future__ import annotations

from collections.abc import Collection, Iterable, Iterator
from dataclasses import dataclass, field
from functools import lru_cache
from itertools import islice
import re

from .inventory import BEHIND_HYBRID_NOTE, PPK_NOTE, DiscoveryItem, make_discovery


__all__ = ["Connection", "Proposal", "Setting", "is_ipsec", "parse_ipsec_config", "read_connections", "read_proposal"]

_SWANCTL_RE = re.compile(r"(?m)^[^\S\n]*connections[^\S\n]*(?::[^\n{]*)?\{")
_SWANCTL_KEY_RE = re.compile(r"(?m)^[^\S\n]*(?:children[^\S\n]*\{|(?:proposals|remote_addrs|local_addrs|esp_proposals)[^\S\n]*=)")
_CONN_RE = re.compile(r"(?m)^conn[^\S\n]+\S")
_CONN_KEY_RE = re.compile(r"(?m)^[^\S\n]+(?:left|right|also|ike|esp|phase2alg|keyexchange|ikev2|authby|auto|type)\w*[^\S\n]*=")


def is_ipsec(text: str) -> str | None:
    """Tell which of the two formats a file has: `swanctl`, `ipsec` or neither."""
    if _SWANCTL_RE.search(text) and _SWANCTL_KEY_RE.search(text):
        return "swanctl"
    if _CONN_RE.search(text) and _CONN_KEY_RE.search(text):
        return "ipsec"
    return None


@dataclass(frozen=True)
class Setting:
    value: str
    line: int


# The settings this file looks at. Many connections can take theirs from one section, so whatever a
# section keeps is multiplied: names outside this list, long values and long lists are left out.
_KEYS = frozenset(
    "version proposals ppk ppk_required esp_proposals auth "
    "keyexchange ikev2 ike esp phase2alg authby leftauth rightauth auto type".split()
)
_MAX_VALUE = 4_000  # characters, for the 50 proposals that are read
_MAX_SOURCES = 20
_MAX_CHILDREN = 1_000


def _kept(value: str, line: int) -> Setting:
    return Setting(value.strip()[:_MAX_VALUE].strip('"'), line)


def _nearest(names: Iterable[str], known: Collection[str]) -> list[str]:
    """The first sections a list names, each once. No more than these can be followed."""
    return list(islice(dict.fromkeys(name for name in names if name in known), _MAX_SOURCES))


@dataclass
class Connection:
    """One connection with everything it inherits already filled in."""

    name: str
    line: int
    settings: dict[str, Setting] = field(default_factory=dict)
    children: list[dict[str, Setting]] = field(default_factory=list)
    auth: list[Setting] = field(default_factory=list)

    def get(self, *names: str) -> Setting | None:
        return next((self.settings[name] for name in names if name in self.settings), None)

    @property
    def ikev1(self) -> bool:
        version = self.get("version", "keyexchange", "ikev2")
        if version is None:
            return False
        value = version.value.lower()
        if version is self.settings.get("ikev2"):
            return value in ("no", "never")
        return value in ("1", "ikev1")

    @property
    def ppk(self) -> bool:
        """True when a tunnel is only made with a post-quantum preshared key."""
        required = self.get("ppk_required", "ppk")
        return required is not None and required.value.lower() in ("yes", "true", "1", "enabled", "insist") and (
            "ppk" in self.settings and required.value.lower() == "insist" or "ppk_required" in self.settings
        )


# -- proposals ---------------------------------------------------------------------------------

_DH_NUMBERS = {
    "1": "modp768", "2": "modp1024", "5": "modp1536", "14": "modp2048", "15": "modp3072", "16": "modp4096",
    "17": "modp6144", "18": "modp8192", "19": "ecp256", "20": "ecp384", "21": "ecp521", "22": "modp1024s160",
    "23": "modp2048s224", "24": "modp2048s256", "25": "ecp192", "26": "ecp224", "27": "ecp224bp", "28": "ecp256bp",
    "29": "ecp384bp", "30": "ecp512bp", "31": "x25519", "32": "x448",
}  # fmt: skip
_ADDITIONAL_RE = re.compile(r"(?:addke|ke)([1-7])[=_](.+)")
_MLKEM_RE = re.compile(r"ml_?kem_?(512|768|1024)")
_CIPHERS = (
    (re.compile(r"3des"), "3des"),
    (re.compile(r"des"), "des"),
    (re.compile(r"blowfish\d*"), "blowfish"),
    (re.compile(r"cast\w*"), "cast5"),
    (re.compile(r"(?:serpent|twofish)\d*"), ""),
    (re.compile(r"camellia(?!_?xcbc)\w*"), "camellia"),
    (re.compile(r"chacha20_?poly1305\w*"), "chacha20-poly1305"),
    (re.compile(r"aes_?(?:cbc|ctr|gcm|ccm)?_?(?:[abc]_?)?(?:(?:8|12|16)_)?(128|192|256)?(?:ctr|gcm|ccm)?\d*"), "aes"),
)
_HASHES = ((re.compile(r"(?:hmac_)?sha1?(?:_(?:96|160))?"), "hmac-sha-1"), (re.compile(r"(?:hmac_)?md5(?:_\d+)?"), "hmac-md5"))
_HYBRIDS = {
    ("x25519", "768"): "x25519mlkem768",
    ("ecp256", "768"): "secp256r1mlkem768",
    ("ecp384", "1024"): "secp384r1mlkem1024",
}


@dataclass
class Proposal:
    """The algorithms one proposal allows. Several of a kind are a choice."""

    groups: list[str] = field(default_factory=list)  # the first key exchange
    additional: dict[str, list[str]] = field(default_factory=dict)  # by slot, 1 to 7
    ciphers: list[tuple[str, str]] = field(default_factory=list)  # (primitive, as written)
    macs: list[tuple[str, str]] = field(default_factory=list)

    @property
    def mlkem(self) -> str | None:
        """The size of the ML-KEM every tunnel under this proposal uses, or None if one can go without."""
        for choices in self.additional.values():
            if choices and all(_MLKEM_RE.fullmatch(name) for name in choices):
                return _size(choices[0])
        if self.groups and all(_MLKEM_RE.fullmatch(name) for name in self.groups):
            return _size(self.groups[0])
        return None

    @property
    def may_mlkem(self) -> str | None:
        """The size of an ML-KEM that this proposal offers, needed or not."""
        named = [name for names in (*self.additional.values(), self.groups) for name in names]
        return next((_size(name) for name in named if _MLKEM_RE.fullmatch(name)), None)

    @property
    def classical(self) -> list[str]:
        return [name for name in self.groups if not _MLKEM_RE.fullmatch(name) and name != "none"]


def _size(name: str) -> str:
    match = _MLKEM_RE.fullmatch(name)
    return match[1] if match else ""


def _group(name: str) -> str | None:
    """One name for each group, whichever program's name it was."""
    numbered = re.fullmatch(r"dh_?(\d+)", name)
    if numbered:
        return _DH_NUMBERS.get(numbered[1])
    if name in ("curve25519", "x25519"):
        return "x25519"
    if name in ("curve448", "x448"):
        return "x448"
    if name in ("none", "modpnone"):
        return "none"
    curve = re.fullmatch(r"(?:ecp|secp)_?(\d{3})(?:r1)?(_?bp)?", name)
    if curve:
        return f"ecp{curve[1]}{'bp' if curve[2] else ''}"
    if re.fullmatch(r"modp\d{3,5}(?:s\d{3})?|gost\d+", name) or _MLKEM_RE.fullmatch(name):
        return name
    return None


@lru_cache(maxsize=512)
def read_proposal(text: str) -> Proposal:
    """Read `aes256-sha256-x25519-ke1_mlkem768` or `aes_gcm256-sha2;dh31;addke1=ml_kem_768`."""
    found = Proposal()
    slot: str | None = None
    for piece in re.split(r"[-;+]", text.lower().strip().rstrip("!").strip()[:2000]):
        # Libreswan also takes `encr=aes;ke=dh31`.
        name = re.sub(r"^(?:ke|encr|prf|integ|sn)=", "", piece.strip())
        extra = _ADDITIONAL_RE.fullmatch(name)
        if extra:
            slot, name = extra[1], extra[2]
        group = _group(name)
        if group is not None:
            # In Libreswan `addke1=a+b` lists choices, so what follows a slot belongs to it.
            (found.additional.setdefault(slot, []) if slot else found.groups).append(group)
            continue
        slot = None
        for pattern, primitive in _CIPHERS:
            match = pattern.fullmatch(name)
            if match:
                size = match[1] if primitive == "aes" else None
                if primitive:
                    found.ciphers.append((f"aes-{size}" if size else primitive, name))
                break
        else:
            found.macs += [(primitive, name) for pattern, primitive in _HASHES if pattern.fullmatch(name)][:1]
    return found


# -- swanctl.conf ------------------------------------------------------------------------------

_OPEN_RE = re.compile(r"[ \t]*([\w.%*@/-]+|\"[^\"\n]*\")\s*(?::([^{}=\n]*))?\{")
_PAIR_RE = re.compile(r"[ \t]*([\w.%*@-]+)[ \t]*=[ \t]*((?:\"(?:\\.|[^\"\\])*\"|[^\"#{}\n])*)")


@dataclass
class _Section:
    name: str
    line: int
    parents: list[str]
    settings: dict[str, Setting] = field(default_factory=dict)
    inside: list[_Section] = field(default_factory=list)


def _read_sections(text: str) -> _Section:
    top = _Section("", 1, [])
    around = [top]
    at, line = 0, 1
    while at < len(text):
        char = text[at]
        if char == "\n":
            at, line = at + 1, line + 1
        elif char in " \t\r":
            at += 1
        elif char == "#":
            at = _line_end(text, at)
        elif char == "}":
            around = around[:-1] if len(around) > 1 else around
            at += 1
        elif opening := _OPEN_RE.match(text, at):
            parents = [p.strip().rpartition(".")[2] for p in (opening[2] or "").split(",") if p.strip()]
            section = _Section(opening[1].strip('"'), line, parents)
            around[-1].inside.append(section)
            if len(around) < 50:
                around.append(section)
            line += opening[0].count("\n")
            at = opening.end()
        elif pair := _PAIR_RE.match(text, at):
            if pair[1].lower() in _KEYS:
                around[-1].settings[pair[1].lower()] = _kept(pair[2], line)
            line += pair[0].count("\n")
            at = pair.end()
        else:
            at = _line_end(text, at)
    return top


def _line_end(text: str, at: int) -> int:
    end = text.find("\n", at)
    return len(text) if end < 0 else end


def _swanctl_connections(text: str) -> Iterator[Connection]:
    top = _read_sections(text)
    named: dict[str, _Section] = {}
    every: list[_Section] = []
    stack = [top]
    while stack:
        section = stack.pop()
        named.setdefault(section.name, section)
        every.append(section)
        stack += section.inside
    for section in every:
        section.parents = _nearest(section.parents, named)

    def lineage(section: _Section) -> list[_Section]:
        """A section and the ones it takes settings from, nearest first."""
        found, waiting = [section], list(section.parents)
        while waiting and len(found) < _MAX_SOURCES:
            parent = named[waiting.pop(0)]
            if not any(parent is one for one in found):
                found.append(parent)
                waiting += parent.parents
        return found

    merged: dict[int, dict[str, Setting]] = {}

    def child_settings(child: _Section) -> dict[str, Setting]:
        if id(child) not in merged:
            merged[id(child)] = {k: v for s in reversed(lineage(child)) for k, v in s.settings.items()}
        return merged[id(child)]

    # A template at the top level is no connection of its own.
    for group in (s for s in top.inside if s.name == "connections"):
        for section in group.inside:
            line = lineage(section)
            connection = Connection(section.name, section.line)
            for source in line:
                for key, setting in source.settings.items():
                    connection.settings.setdefault(key, setting)
                for inner in source.inside:
                    if inner.name == "children":
                        room = _MAX_CHILDREN - len(connection.children)
                        connection.children += [child_settings(child) for child in inner.inside[:room]]
                    elif inner.name.startswith(("local", "remote")) and "auth" in inner.settings:
                        connection.auth.append(inner.settings["auth"])
            yield connection


# -- ipsec.conf --------------------------------------------------------------------------------


def _ipsec_connections(text: str) -> Iterator[Connection]:
    sections: dict[str, tuple[int, dict[str, Setting], list[str]]] = {}
    current: tuple[int, dict[str, Setting], list[str]] | None = None
    for number, line in enumerate(text.splitlines(), 1):
        body = line.split("#", 1)[0].rstrip()
        if not body.strip():
            continue
        head = re.match(r"(conn|config|ca)[ \t]+(\S+)", body)
        if head:
            current = sections.setdefault(head[2], (number, {}, [])) if head[1] == "conn" else None
        elif current is not None and body[0] in " \t" and "=" in body:
            key, _, value = body.strip().partition("=")
            key = key.strip().lower()
            if key == "also":
                current[2].extend(re.split(r"[\s,]+", value.strip()))
            elif key in _KEYS:
                current[1][key] = _kept(value, number)

    used = {name for _, _, also in sections.values() for name in also}
    follows = {name: _nearest(also, sections) for name, (_, _, also) in sections.items()}
    for name, (number, settings, _) in sections.items():
        # The defaults count by themselves only when the connections are in other files.
        if name == "%default" and (len(sections) > 1 or not settings.keys() & {"ike", "esp", "phase2alg"}):
            continue
        merged = dict(settings)
        waiting, seen = [name], set()
        while waiting and len(seen) < _MAX_SOURCES:
            source = waiting.pop(0)
            if source in seen:
                continue
            seen.add(source)
            for key, setting in sections[source][1].items():
                merged.setdefault(key, setting)
            waiting += follows[source]
        if name in used and "auto" not in settings:
            continue  # a part of other connections; what it says shows up in those
        for key, setting in sections.get("%default", (0, {}, []))[1].items():
            merged.setdefault(key, setting)
        if merged.get("type", Setting("", 0)).value.lower() in ("passthrough", "drop", "reject"):
            continue
        child = {"esp_proposals": merged[key] for key in ("esp", "phase2alg") if key in merged}
        auth = [merged[key] for key in ("authby", "auth", "leftauth", "rightauth") if key in merged]
        yield Connection(name, number, merged, [child] if child else [], auth)


def read_connections(text: str) -> list[Connection]:
    kind = is_ipsec(text)
    if kind is None:
        return []
    return list(_swanctl_connections(text) if kind == "swanctl" else _ipsec_connections(text))


# -- findings ----------------------------------------------------------------------------------

DEFAULTS_NOTE = "names no IKE proposal, and neither strongSwan (as of 6.2) nor Libreswan (as of 5.4) has ML-KEM in its defaults"
_SIGNATURES = (
    (re.compile(r"(?:rsasig|rsa)(?:[-_].*)?"), "rsa", "RSA"),
    (re.compile(r"ecdsa(?:[-_].*)?"), "ecdsa", "ECDSA"),
    (re.compile(r"(?:ed25519|eddsa)(?:[-_].*)?"), "ed25519", "Ed25519"),
)


def _primitive_of(group: str) -> str:
    if group.startswith("modp"):
        return "dh"
    return group if group in ("x25519", "x448") else "ecdh"


def _shown(group: str) -> str:
    small = re.match(r"modp(\d+)", group)
    return f"`{group}`" + (", classically weak < 2048 bits" if small and int(small[1]) < 2048 else "")


def parse_ipsec_config(text: str, location: str) -> list[DiscoveryItem]:
    """List what every IPsec connection in a file uses. A line that ten connections share counts once."""
    items: list[DiscoveryItem] = []
    seen: set[tuple[int, str]] = set()
    silent: list[Connection] = []

    def add(line: int, primitive: str, detail: str, confidence: str = "high") -> None:
        if (line, primitive) not in seen:
            seen.add((line, primitive))
            items.append(
                make_discovery(
                    source="config", location=f"{location}:{line}", primitive=primitive, detail=detail,
                    internet_facing=True, confidence=confidence,
                )
            )  # fmt: skip

    read: set[int] = set()  # settings whose ciphers and signatures are listed, since connections share them
    for connection in read_connections(text):
        who = f"IPsec connection `{connection.name[:80]}`"
        named = connection.get("proposals", "ike")
        proposals = [read_proposal(p) for p in named.value.split(",")[:50]] if named else []
        offers_default = named is None or any(p.strip().lower() == "default" for p in named.value.split(","))
        ppk = f" ({PPK_NOTE})" if connection.ppk and not connection.ikev1 else ""

        if named is None or not any(p.groups or p.additional for p in proposals):
            if connection.ikev1:
                add(connection.line, "ecdh", f"{who} uses IKEv1, which has no way to add ML-KEM", "medium")
            elif ppk:
                add(connection.line, "ecdh", f"{who} {DEFAULTS_NOTE}{ppk}", "medium")
            else:
                silent.append(connection)
        else:
            _key_exchange(add, connection, who, named, proposals, ppk, offers_default)

        for source, what in ((named, "IKE"), *((child.get("esp_proposals"), "ESP") for child in connection.children)):
            if source is None or id(source) in read:
                continue
            read.add(id(source))
            for proposal in (read_proposal(p) for p in source.value.split(",")[:50]):
                for primitive, written in proposal.ciphers:
                    add(source.line, primitive, f"{who}: {what} cipher `{written}`")
                for primitive, written in proposal.macs:
                    add(source.line, primitive, f"{who}: {what} integrity `{written}`")
        for auth in connection.auth:
            if id(auth) in read:
                continue
            read.add(id(auth))
            for word in re.split(r"[\s,]+", auth.value.lower()):
                for pattern, primitive, label in _SIGNATURES:
                    if pattern.fullmatch(word):
                        add(auth.line, primitive, f"{who}: {label} authentication in `{word}`")
                if re.fullmatch(r"(?:rsa|ecdsa)[-_]sha1", word):
                    add(auth.line, "sha-1", f"{who}: signatures over SHA-1 in `{word}`")

    if silent:
        more = f", and so do {len(silent) - 1} more in this file" if len(silent) > 1 else ""
        add(silent[0].line, "ecdh", f"IPsec connection `{silent[0].name[:80]}` {DEFAULTS_NOTE}{more}", "medium")
    return items


def _key_exchange(add, connection, who, named, proposals, ppk, offers_default) -> None:  # type: ignore[no-untyped-def]
    """Say what the IKE key exchange of one connection comes down to."""
    sizes = [None if connection.ikev1 else p.mlkem for p in proposals]
    offered = next((p for p in proposals if not connection.ikev1 and p.may_mlkem), None)
    if offered is not None:
        size = offered.may_mlkem or ""
        base = offered.classical[0] if offered.classical else ""
        primitive = _HYBRIDS.get((base, size), f"ml-kem-{size}")
        add(named.line, primitive, f"{who}: IKE key exchange ML-KEM-{size}" + (f" with `{base}`" if base else ""))
    late = "" if offered else next(
        (
            " ML-KEM in its ESP proposals protects a tunnel only after the first rekey"
            for child in connection.children
            if "esp_proposals" in child and any(read_proposal(p).may_mlkem for p in child["esp_proposals"].value.split(",")[:50])
        ),
        "",
    )
    old = ". IKEv1 has no way to add ML-KEM" if connection.ikev1 else ""
    for proposal, size in zip(proposals, sizes):
        if size:
            continue  # its classical group is one half of a hybrid
        for group in proposal.classical:
            note = f" ({BEHIND_HYBRID_NOTE})" if offered else ppk
            add(
                named.line, _primitive_of(group),
                f"{who}: IKE key exchange {_shown(group)}{old}{'.' if late and not old else ''}{late}{note}",
            )  # fmt: skip
    if offered and offers_default:
        add(named.line, "ecdh", f"{who}: `default` allows an IKE key exchange without ML-KEM ({BEHIND_HYBRID_NOTE})")


def connections_without_mlkem(text: str) -> list[Connection]:
    """The connections whose IKE key exchange never includes ML-KEM and that no PPK covers."""
    found = []
    for connection in read_connections(text):
        named = connection.get("proposals", "ike")
        offered = named is not None and any(read_proposal(p).may_mlkem for p in named.value.split(",")[:50])
        if connection.ikev1 or not (offered or connection.ppk):
            found.append(connection)
    return found
