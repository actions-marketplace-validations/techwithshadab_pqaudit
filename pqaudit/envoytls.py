"""Read the TLS settings in an Envoy config, wherever YAML lets them be written.

The same setting can be a line of its own, part of `tls_params: { ... }`, a quoted key or JSON.
A reader that knows one of these misses the others, and a patch that adds a second
`ecdh_curves` next to a quoted one changes nothing: Envoy keeps the last of the two. So the scan
and the patch both work from the positions found here.
"""

from __future__ import annotations

from bisect import bisect_right
from dataclasses import dataclass, field
import re


__all__ = ["EnvoyContext", "Setting", "is_envoy", "read_contexts"]

_SETTINGS = (
    "ecdh_curves",
    "cipher_suites",
    "tls_minimum_protocol_version",
    "tls_maximum_protocol_version",
    "compliance_policies",
)
_KEY_RE = re.compile(
    r"(?P<quote>[\"']?)\b(?P<name>common_tls_context|tls_params|" + "|".join(_SETTINGS) + r")\b(?P=quote)[ \t]*:(?=[\s\[{\"']|$)"
)
_HIDDEN_RE = re.compile(r"\"(?:\\.|[^\"\\\n])*\"|'(?:''|[^'\n])*'|(?:(?<=\s)|^)#[^\n]*", re.MULTILINE)
_BRACKET_RE = re.compile(r"[\[\]{}]")
_WORD_RE = re.compile(r"[\w.+|:!-]+")


def is_envoy(text: str) -> bool:
    return "transport_sockets.tls.v3" in text or "transport_sockets.quic.v3" in text


@dataclass(frozen=True)
class Setting:
    """One key: where it starts, and where its value starts and ends."""

    name: str
    start: int
    value_start: int
    value_end: int
    flow: bool  # `[ ... ]` or `{ ... }`, as opposed to lines below the key
    quoted: bool
    line: int
    words: tuple[str, ...] = ()  # what the value names, without comments and quotes


@dataclass
class EnvoyContext:
    """One `common_tls_context` with the settings of its `tls_params`."""

    context: Setting
    params: Setting | None = None
    settings: dict[str, Setting] = field(default_factory=dict)

    def words(self, name: str) -> tuple[str, ...]:
        return self.settings[name].words if name in self.settings else ()


class _Yaml:
    """Just enough YAML to tell where the value of a key ends."""

    def __init__(self, text: str) -> None:
        self.text = text
        # Comments and what stands in quotes are blanked, so that no bracket in them counts.
        self.plain = _HIDDEN_RE.sub(lambda m: re.sub(r"[^\n]", "#" if m[0][0] == "#" else "q", m[0]), text)
        self.uncommented = _HIDDEN_RE.sub(lambda m: " " * len(m[0]) if m[0][0] == "#" else m[0], text)
        self.lines = [0, *(m.end() for m in re.finditer("\n", text))]
        self._closing: dict[int, int] | None = None

    def line_of(self, position: int) -> int:
        return bisect_right(self.lines, position)

    def closing(self, position: int) -> int:
        """The bracket that closes the one at this position, or the end of the text."""
        if self._closing is None:
            self._closing = {}
            opened: list[int] = []
            for bracket in _BRACKET_RE.finditer(self.plain):
                if bracket[0] in "[{":
                    opened.append(bracket.start())
                elif opened:
                    self._closing[opened.pop()] = bracket.start()
        return self._closing.get(position, len(self.text))

    def below(self, key: int) -> int:
        """Where the lines under a key end: at the first one that is not indented deeper."""
        number = self.line_of(key)
        start = self.lines[number - 1]
        lead = re.match(r"[ ]*(?:-[ ]+)*", self.text[start:key])
        depth = lead.end() if lead else 0
        dash_depth = len(self.text[start:key]) - len(self.text[start:key].lstrip(" "))
        end = self.lines[number] if number < len(self.lines) else len(self.text)
        for index in range(number, len(self.lines)):
            begin = self.lines[index]
            stop = self.lines[index + 1] if index + 1 < len(self.lines) else len(self.text)
            line = self.uncommented[begin:stop]
            if not line.strip():
                continue
            here = len(line) - len(line.lstrip(" "))
            # A list may sit at the depth of its own key, unless the key itself follows a dash.
            listed = here == depth == dash_depth and line.lstrip(" ").startswith("- ")
            if here <= depth and not listed:
                break
            end = stop
        return end


def _read(yaml: _Yaml, key: re.Match[str]) -> Setting:
    after = key.end()
    while after < len(yaml.text) and yaml.uncommented[after] in " \t":
        after += 1
    rest = yaml.uncommented[after : after + 1]
    if rest in ("[", "{"):
        flow, start, end = True, after, min(yaml.closing(after) + 1, len(yaml.text))
    elif rest in ("", "\n", "\r"):
        flow, start, end = False, after, yaml.below(key.start())
    else:  # one value, up to the end of the line or of the braces it is in
        quoted = re.match(r"\"[^\"\n]*\"|'[^'\n]*'", yaml.uncommented[after : after + 200])
        plain = quoted or re.match(r"[^\s,}\]]+", yaml.uncommented[after : after + 200])
        flow, start, end = False, after, after + (plain.end() if plain else 0)
    words = tuple(_WORD_RE.findall(re.sub(r"[\"']", " ", yaml.uncommented[start : min(end, start + 4000)])))
    return Setting(
        key["name"], key.start(), start, end, flow, bool(key["quote"]), yaml.line_of(key.start()),
        tuple(w.removeprefix("-") for w in words if w.strip("-")),
    )  # fmt: skip


def read_contexts(text: str) -> list[EnvoyContext]:
    """Find every TLS context in an Envoy config, in the order they are written."""
    yaml = _Yaml(text)
    found: list[EnvoyContext] = []
    for key in _KEY_RE.finditer(yaml.uncommented):
        name = key["name"]
        if name == "common_tls_context":
            found.append(EnvoyContext(_read(yaml, key)))
            continue
        # Contexts do not nest, so a setting can only belong to the last one that began.
        if not found or not found[-1].context.value_start <= key.start() < found[-1].context.value_end:
            continue
        current = found[-1]
        if name == "tls_params":
            current.params = _read(yaml, key)
        elif current.params and current.params.value_start <= key.start() < current.params.value_end:
            current.settings[name] = _read(yaml, key)
    return found
