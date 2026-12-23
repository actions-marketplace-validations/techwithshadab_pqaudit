"""Find calls to cryptographic libraries in languages pqaudit has no parser for.

This is not a compiler. It reads a file once as a stream of names, looks each one up in the
tables in `pqaudit.rules`, and works out the algorithm from the arguments. Three things that
defeat a plain text search are handled:

- renamed imports: `import stdaes "crypto/aes"`, `const { createHash: h } = require("crypto")`
- constants and variables: `static final String ALG = "DES";` used further down
- one level of wrapper: `cipher(String alg) { Cipher.getInstance(alg) }` called as `cipher("DES")`,
  reported where the algorithm is named, since that is the line someone has to change

What it cannot see: algorithms read from a file or built at run time, and constants or
wrappers defined in another file. The accuracy page states how often that matters.
"""

from __future__ import annotations

from bisect import bisect_left, bisect_right
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
import re
from typing import TYPE_CHECKING

from .algnames import constant_name
from .ssh import ssh_kex_in_string

if TYPE_CHECKING:
    from .rules.core import Language, Rule

__all__ = ["Arg", "Call", "Hit", "scan_api_calls"]

TLS_SUITE = "TLS cipher suite"
_MAX_ARGS_CHARS = 1500
_MAX_WRAPPER_CALLS = 200
_MAX_STRINGS = 200  # one argument can stand for
_IDENT = r"[A-Za-z_$][\w$]*"
_CHAIN_RE = re.compile(
    rf"{_IDENT}(?:\s*(?:\?\.|\.|::|->)\s*{_IDENT}|(?:::)?<[\w\s,.:&'<>\[\]]{{1,80}}>(?:::|\.){_IDENT})*"
)
_PART_RE = re.compile(_IDENT)
_BRACE_RE = re.compile(r"[{}]")
_GENERICS_RE = re.compile(r"<[^<>]{0,200}>")
_DELIM_RE = re.compile(r"[()\[\]{},]")
_KEYWORDS = frozenset(
    "if for while switch catch synchronized return else do try new throw match loop unless until elsif when"
    " foreach using lock fixed function func fn def sizeof typeof await yield assert in of and or not".split()
)
# A name right after another name is being declared (`int RSA_size(const RSA *r);`),
# unless that other name is one of these.
_NOT_A_TYPE = frozenset(
    "return else do case goto throw new await yield in of and or not typeof print echo puts defer go when"
    " then assert try move ref out static_cast co_return co_await instanceof is as let var val const auto"
    " delete".split()
)


@dataclass(frozen=True)
class Hit:
    """One use of a primitive. `at` overrides the position when the evidence is elsewhere."""

    primitive: str
    note: str = ""
    at: int | None = None


@dataclass(frozen=True)
class Arg:
    """One argument of a call, as written, and where it starts."""

    text: str
    start: int


@dataclass
class _Function:
    name: str
    params: list[tuple[str, str]]  # (name, default literal)
    start: int
    body: int
    end: int
    parent: int = -1  # index of the function around this one


@dataclass
class Source:
    """A source file with comments, and then strings, blanked out. Offsets never change."""

    text: str
    language: Language
    code: str = ""
    bare: str = ""
    aliases: dict[str, str] = field(default_factory=dict)
    packages: dict[str, str] = field(default_factory=dict)
    _lines: list[int] = field(default_factory=list)
    _values: dict[str, list[Arg]] | None = None
    _outside: dict[str, list[Arg]] = field(default_factory=dict)
    _functions: list[_Function] | None = None
    _passed: dict[tuple[int, int], list[tuple[str, int | None]]] = field(default_factory=dict)
    _consumed: list[tuple[int, int]] = field(default_factory=list)
    _suites: set[str] = field(default_factory=set)
    _refusals: list[int] | None = None  # where a list of refused algorithms begins
    _blocks: tuple[list[int], list[int], list[int]] | None = None
    # Indexes, so that a file with ten thousand functions is read once and not ten thousand times.
    _strings: dict[tuple[int, str, int], list[tuple[str, int | None]]] = field(default_factory=dict)
    _calls: dict[str, list[int]] | None = None
    _classes: tuple[set[str], set[str]] | None = None

    def __post_init__(self) -> None:
        self.code, self.bare = _blank_comments_and_strings(self.text, self.language)
        if self.language.dot_joins:
            self.bare = self.bare.replace(".", "+")
        if not self.language.arrow_member:
            self.bare = self.bare.replace("->", "=>")
        self._lines = [m.start() for m in re.finditer("\n", self.text)]

    def leave_out(self, block: re.Pattern[str]) -> None:
        """Blank every block that starts with this pattern, up to its closing brace."""
        spans: list[tuple[int, int]] = []
        opening = block.search(self.bare)
        while opening:
            depth, stop = 1, len(self.bare)
            for brace in _BRACE_RE.finditer(self.bare, opening.end()):
                depth += 1 if brace.group() == "{" else -1
                if depth == 0:
                    stop = brace.end()
                    break
            spans.append((opening.start(), stop))
            opening = block.search(self.bare, stop)
        for name in ("code", "bare") if spans else ():
            text, kept, last = getattr(self, name), [], 0
            for start, stop in spans:
                kept += [text[last:start], _spaces(text[start:stop])]
                last = stop
            setattr(self, name, "".join([*kept, text[last:]]))

    def line_of(self, position: int) -> int:
        return bisect_right(self._lines, position - 1) + 1

    # -- constants, variables and wrappers -------------------------------------------------

    def values(self) -> dict[str, list[Arg]]:
        """What each name in the file is set to, in order: name -> right-hand sides."""
        if self._values is None:
            self._values = {}
            for pattern in self.language.assignments:
                for match in pattern.finditer(self.code):
                    value = Arg(match["value"], match.start("value"))
                    self._values.setdefault(match["name"].lstrip("$@"), []).append(value)
            for values in self._values.values():
                values.sort(key=lambda v: v.start)
        return self._values

    def functions(self) -> list[_Function]:
        if self._functions is None:
            self._functions = _find_functions(self)
        return self._functions

    def enclosing(self, position: int) -> list[_Function]:
        """The functions around a position, innermost first."""
        functions = self.functions()
        index = bisect_right(functions, position, key=lambda f: f.start) - 1
        around: list[_Function] = []
        while index >= 0 and len(around) < 20:
            if position < functions[index].end:
                around.append(functions[index])
            index = functions[index].parent
        return around

    def strings(self, arg: Arg, depth: int = 0) -> list[tuple[str, int | None]]:
        """Work out which strings an argument can be: [(string, position to report or None)]."""
        key = (arg.start, arg.text, depth)
        if key not in self._strings:
            self._strings[key] = self._read_strings(arg, depth)[:_MAX_STRINGS]
        return self._strings[key]

    def _read_strings(self, arg: Arg, depth: int) -> list[tuple[str, int | None]]:
        text = arg.text.strip()
        unwrapped = _SAME_NAME_RE.fullmatch(text)
        if unwrapped:
            inside = unwrapped["a"] or unwrapped["b"]
            return (
                self.strings(Arg(inside, arg.start + arg.text.index(inside)), depth + 1) if depth < 4 else []
            )
        literals = list(_STRING_RE.finditer(text))
        if literals:
            values = [_INTERPOLATED_RE.sub("", m.group()[1:-1]) for m in literals[:6]]
            rest = _STRING_RE.sub("", text)
            if not rest.strip(" \t\r\n+.&()"):  # "AES" or "AES" + "/GCM/NoPadding"
                values = ["".join(values)]
            elif _JOINED_RE.search(_STRING_RE.sub('""', text)):  # "aes-" + bits + "-cbc"
                values = ["".join(values)]
            elif not _CHOICE_RE.search(rest):  # alg.sub("RS", "SHA") does not name an algorithm
                return []
            # What is left of "SHA" + bits says nothing about which SHA it is.
            return [(v, None) for v in values if not re.fullmatch(r"(?i)sha3?[-_]?", v) or v == text[1:-1]]
        if depth > 3 or len(text) > 120 or not _NAME_RE.fullmatch(text):
            return []
        names = _PART_RE.findall(text)
        return self._named(names[-1].lstrip("$"), arg.start, depth)

    def _named(self, name: str, position: int, depth: int) -> list[tuple[str, int | None]]:
        known = self.values().get(name, [])
        stop = bisect_right(known, position - 1, key=lambda v: v.start)
        for function in self.enclosing(position):
            first = bisect_right(known, function.body, key=lambda v: v.start)
            if first < stop:
                return self._all(known[max(first, stop - 4) : stop], depth)
            for index, (parameter, default) in enumerate(function.params):
                if parameter == name:
                    return [
                        *self._from_callers(function, index, depth),
                        *([(default, None)] if default else []),
                    ]
        if name not in self._outside:
            self._outside[name] = [v for v in known if not self.enclosing(v.start)] or known
        # A constant from another file still says what it is: `KeyProperties.DIGEST_SHA256`.
        outside = self._outside[name]
        return (
            self._all(self._in_scope(outside, position)[-4:], depth)
            or self._all(outside[-4:], depth)
            or [(value, None) for value in constant_name(name)]
        )

    def _in_scope(self, values: list[Arg], position: int) -> list[Arg]:
        """Of several constants with one name, those of the class around a position."""
        if len(values) < 2 or len(values) > 50:
            return values
        blocks = [self._block_around(value.start) for value in values]
        around = [block if block[0] < position < block[1] else (-1, 0) for block in blocks]
        innermost = max(around)
        return [value for value, block in zip(values, around) if block == innermost]

    def _block_around(self, position: int) -> tuple[int, int]:
        """The innermost `{ ... }` around a position, or the whole file."""
        if self._blocks is None:
            self._blocks = _find_blocks(self.bare)
        starts, ends, parents = self._blocks
        index = bisect_right(starts, position) - 1
        for _ in range(200):
            if index < 0:
                break
            if position < ends[index]:
                return starts[index], ends[index]
            index = parents[index]
        return -1, len(self.bare) + 1

    def _all(self, values: list[Arg], depth: int) -> list[tuple[str, int | None]]:
        return [found for value in values for found in self.strings(value, depth + 1)]

    def _from_callers(self, function: _Function, index: int, depth: int) -> list[tuple[str, int | None]]:
        """What callers in this file pass for a parameter, reported where they pass it."""
        key = (function.start, index)
        if key not in self._passed:
            self._passed[key] = []  # stops a function that calls itself
            found: list[tuple[str, int | None]] = []
            calls = self.calls_to(function.name)
            if function.name in self.classes()[0]:  # a constructor, also called as `this(...)`
                calls = sorted([*calls, *self.calls_to("this")])
            for open_paren in calls[:_MAX_WRAPPER_CALLS]:
                if function.start <= open_paren < function.end:
                    continue
                args = self.args(open_paren)
                if index < len(args):
                    start = args[index].start + len(args[index].text) - len(args[index].text.lstrip())
                    found += [
                        (value, start if at is None else at)
                        for value, at in self.strings(args[index], depth + 1)
                    ]
            self._passed[key] = found
        return self._passed[key]

    def calls_to(self, name: str) -> list[int]:
        """Where the parentheses open that follow a name."""
        if self._calls is None:
            self._calls = {}
            for match in _NAME_CALLED_RE.finditer(self.bare):
                self._calls.setdefault(match[1], []).append(match.end() - 1)
        return self._calls.get(name, [])

    def classes(self) -> tuple[set[str], set[str]]:
        """The names that follow `class`, and those of classes and structs with a body."""
        if self._classes is None:
            named = {match[1] for match in _CLASS_RE.finditer(self.bare)}
            self._classes = named, {match[1] for match in _CLASS_BODY_RE.finditer(self.bare)}
        return self._classes

    def args(self, open_paren: int) -> list[Arg]:
        """Split the arguments of the call that opens here. Empty when it never closes."""
        depth, start = 0, open_paren + 1
        found: list[Arg] = []
        for delimiter in _DELIM_RE.finditer(self.bare, open_paren, open_paren + _MAX_ARGS_CHARS):
            char = delimiter.group()
            if char in "([{":
                depth += 1
            elif char == ",":
                if depth == 1:
                    found.append(Arg(self.code[start : delimiter.start()], start))
                    start = delimiter.end()
            else:
                depth -= 1
                if depth == 0:
                    last = self.code[start : delimiter.start()]
                    if last.strip() or found:
                        found.append(Arg(last, start))
                    return found
        return []

    def consume(self, open_paren: int) -> None:
        """Hash functions named inside this call are its parameters, not separate uses."""
        args = self.args(open_paren)
        if args:
            self._consumed.append((open_paren, args[-1].start + len(args[-1].text)))

    def consumed(self, position: int) -> bool:
        return any(start < position < end for start, end in self._consumed[-8:])


@dataclass
class Call:
    """A name that matched a rule, with what a rule needs to read its arguments."""

    source: Source
    parts: list[str]
    index: int
    start: int
    open_paren: int | None
    after: int
    chain_start: int = 0

    @property
    def name(self) -> str:
        return self.parts[self.index]

    @property
    def previous(self) -> str:
        return self.parts[self.index - 1] if self.index else ""

    @property
    def following(self) -> str:
        return self.parts[self.index + 1] if self.index + 1 < len(self.parts) else ""

    def args(self) -> list[Arg]:
        return [] if self.open_paren is None else self.source.args(self.open_paren)

    def strings(self, index: int) -> list[tuple[str, int | None]]:
        args = self.args()
        return self.source.strings(args[index]) if -len(args) <= index < len(args) else []

    def text(self, index: int) -> str:
        args = self.args()
        return args[index].text.strip() if -len(args) <= index < len(args) else ""

    def number(self, index: int) -> int | None:
        text = self.text(index).replace("_", "")
        return int(text) if re.fullmatch(r"\d{1,6}", text) else None

    def tail(self, size: int = 1200) -> str:
        """The code that follows, for settings applied in a later statement."""
        return self.source.code[self.after : self.after + size]

    def assigned_to(self) -> str:
        """The variable this call's result goes into, if it is a plain assignment."""
        before = self.source.bare[max(0, self.chain_start - 120) : self.chain_start]
        match = re.search(rf"({_IDENT})\s*(?::\s*[\w<>.\[\]?]+\s*)?(?::?=)\s*(?:await\s+|new\s+|&)?$", before)
        return match[1] if match else ""


_NAME_CALLED_RE = re.compile(rf"(?<![\w$])({_IDENT}[?!]?)[ \t]*\(")  # Ruby has `valid?(x)`
_MARGIN_RE = re.compile(r"[ \t]*")
_END_RE = re.compile(r"(?m)^([ \t]*)end\b")
_CLASS_RE = re.compile(rf"\bclass\s+({_IDENT})")
_CLASS_BODY_RE = re.compile(rf"\b(?:class|struct)\s+({_IDENT})\b(?=[^;()]{{0,200}}\{{)")
_NAME_RE = re.compile(rf"[&*\s]*\$?{_IDENT}(?:(?:\.|::|->){_IDENT})*(?:\(\))?(?:!!|!|\?)?(?:\s+as\s+\w+)?")

# Something that gives back the name it was given: `strtolower($cipher)`, `alg.toLowerCase()`.
_SAME_NAME_RE = re.compile(
    r"(?:strtolower|strtoupper|trim|String|str|strings\.ToLower|strings\.ToUpper)\(\s*(?P<a>[\w$.>\-:]{1,80})\s*\)"
    r"|(?P<b>[\w$.>\-:]{1,80})\.(?:toLowerCase|toUpperCase|lowercased|uppercased|lowercase|uppercase|toString|to_s|downcase"
    r"|upcase|ToLower|ToUpper|ToLowerInvariant|ToUpperInvariant|as_str|as_ref|to_string|trim|strip)\(?\)?"
)

# A choice or a default: x ? "a" : "b", opt || "sha256", env("ALG", "aes-256-gcm").
_CHOICE_RE = re.compile(
    r"\?|\|\||\bor\b|\bif\b|(?i:env|propert|default|config|option|setting|param|orelse|valueof|\bstring\b|\bfetch\b|\bget\b)"
)
_JOINED_RE = re.compile(r"\"\"\s*[+.]|[+.]\s*\"\"")
_INTERPOLATED_RE = re.compile(r"[#$]\{[^}]*\}|\\\([^)]*\)|\$\w+|\{[^}]*\}")

# -- lexing ------------------------------------------------------------------------------------

_KEX_HINT_RE = re.compile(r"(?:nistp\d{3}|group\w{0,3}|exchange|25519|448|nistp384)-sha\d")
_STRING_RE = re.compile(r'"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'|`(?:\\.|[^`\\])*`')


def _spaces(text: str) -> str:
    return re.sub(r"[^\n]", " ", text)


def _blank_string(literal: str, language: Language) -> str:
    """Blank what a string says, but keep the code inside `"#{Digest::MD5.hexdigest(x)}"`."""
    if len(literal) < 2:
        return literal
    blank = literal[0] + _spaces(literal[1:-1]) + literal[-1]
    if language.interpolation is None:
        return blank
    for part in language.interpolation.finditer(literal):
        inside = _STRING_RE.sub(lambda m: m.group()[0] + _spaces(m.group()[1:-1]) + m.group()[-1], part[1])
        blank = blank[: part.start(1)] + inside + blank[part.end(1) :]
    return blank


def _blank_comments_and_strings(text: str, language: Language) -> tuple[str, str]:
    """Return the text without comments, and without comments or string contents."""
    code: list[str] = []
    bare: list[str] = []
    last = 0
    for token in language.tokens.finditer(text):
        plain = text[last : token.start()]
        code.append(plain)
        bare.append(plain)
        chunk = token.group()
        if token.lastgroup == "comment":
            code.append(_spaces(chunk))
            bare.append(code[-1])
        else:
            code.append(chunk)
            bare.append(_blank_string(chunk, language))
        last = token.end()
    code.append(text[last:])
    bare.append(text[last:])
    return "".join(code), "".join(bare)


def _find_blocks(bare: str) -> tuple[list[int], list[int], list[int]]:
    """Where each `{ ... }` starts and ends, and which one is around it."""
    starts: list[int] = []
    ends: list[int] = []
    parents: list[int] = []
    around: list[int] = []
    for brace in _BRACE_RE.finditer(bare):
        if brace.group() == "{":
            starts.append(brace.start())
            ends.append(len(bare))
            parents.append(around[-1] if around else -1)
            around.append(len(starts) - 1)
        elif around:
            ends[around.pop()] = brace.start()
    return starts, ends, parents


def _find_functions(source: Source) -> list[_Function]:
    """Find function definitions and their parameters, for wrappers and local variables."""
    closing: dict[int, int] = {}
    stack: list[int] = []
    for brace in re.finditer(r"[{}]", source.bare):
        if brace.group() == "{":
            stack.append(brace.start())
        elif stack:
            closing[stack.pop()] = brace.start()

    ends: dict[str, list[int]] = {}  # Ruby: where the lines are that say `end`, by indent
    if source.language.block_end is not None:
        for line in _END_RE.finditer(source.bare):
            ends.setdefault(line[1], []).append(line.start())

    found: list[_Function] = []
    for pattern in source.language.functions:
        for match in pattern.finditer(source.bare):
            name = match["name"]
            if name in _KEYWORDS:
                continue
            opened = match.end() - 1
            if source.bare[opened] == "{":
                end = closing.get(opened, len(source.bare))
            elif source.language.block_end is not None:  # Ruby: up to `end` at the same indent
                margin = _MARGIN_RE.match(source.bare, source.bare.rfind("\n", 0, match.start("name")) + 1)
                same = ends.get(margin.group() if margin else "", [])
                after = bisect_left(same, opened)
                end = same[after] if after < len(same) else len(source.bare)
            else:  # an expression body: up to the end of the statement
                stop = re.compile(r"[;\n]").search(source.bare, match.end())
                end = stop.start() if stop else len(source.bare)
            written = _GENERICS_RE.sub("", source.code[match.start("params") : match.end("params")])
            params = [_parameter(p, source.language) for p in _GENERICS_RE.sub("", written).split(",")]
            found.append(
                _Function(name, [p for p in params if p[0] != "self"], match.start(), match.end(), end)
            )

    found.sort(key=lambda f: (f.start, -f.end))
    around: list[int] = []
    for index, function in enumerate(found):
        while around and found[around[-1]].end <= function.start:
            around.pop()
        function.parent = around[-1] if around else -1
        around.append(index)
    return found


def _parameter(text: str, language: Language) -> tuple[str, str]:
    """Read one parameter: `String alg`, `alg: &str`, `alg string` or `$alg = 'sha256'`."""
    before, _, default = text.partition("=")
    named, colon, _ = before.partition(":")
    names = _PART_RE.findall(named)
    literal = _STRING_RE.search(default)
    value = literal.group()[1:-1] if literal else ""
    if not names:
        return ("_", value)
    return (names[0 if language.name_first and not colon else -1].lstrip("$"), value)


# -- matching ----------------------------------------------------------------------------------


def _chains(source: Source, wanted: set[str]) -> Iterator[tuple[list[str], list[int], int | None, int]]:
    """Yield every dotted name that has a wanted part: its parts, where they start, and the
    parenthesis that calls it."""
    bare = source.bare
    for match in _CHAIN_RE.finditer(bare):
        text = match.group()
        if wanted.isdisjoint(_PART_RE.findall(text)):
            continue
        # Type parameters are not part of the name: `Hmac::<Sha256>::new` is `Hmac::new`.
        while "<" in text and (generic := _GENERICS_RE.search(text)):
            for inner in _CHAIN_RE.finditer(text, generic.start(), generic.end()):
                found = [
                    (p.group(), match.start() + p.start()) for p in _PART_RE.finditer(text, *inner.span())
                ]
                yield [p for p, _ in found], [s for _, s in found], None, match.start() + inner.end()
            text = text[: generic.start()] + " " * len(generic.group()) + text[generic.end() :]
        parts = [(p.group(), match.start() + p.start()) for p in _PART_RE.finditer(text)]
        end = match.end()
        after = _CALLED_RE.match(bare, end)
        open_paren = after.end() - 1 if after else None
        yield [p for p, _ in parts], [s for _, s in parts], open_paren, end


# What may stand between a name and its arguments: spaces, and type parameters.
_CALLED_RE = re.compile(r"[ \t]*(?:(?:::)?<[\w\s,.:&'?<>\[\]]{1,120}>\s*)?\(")


def _is_declaration(source: Source, start: int) -> bool:
    """True for `int RSA_size(const RSA *r)`: a name that directly follows another name."""
    before = source.bare[max(0, start - 60) : start].rstrip(" \t\n*&")
    if len(before) == start or not before or not (before[-1].isalnum() or before[-1] in "_>"):
        return False
    if before[-1] == ">":
        return not before.endswith(("->", "=>")) and source.bare[start - 1] in " \t\n*&"
    word = re.search(r"[\w$]+$", before)
    return bool(word) and word.group() not in _NOT_A_TYPE and not word.group().isdigit()


# Words that make the name after them a definition: `func md5(`, `abstract hkdf(`, `const SHA256 =`.
_DEFINES_RE = re.compile(
    r"(?:^|[^\w$.])(?:function|func|fun|fn|def|async|abstract|const|let|var|val|enum|struct|class|interface|trait|type|mod)\s+&?$"
)
_MODIFIERS_RE = re.compile(
    r"\s*(?:(?:public|private|protected|internal|static|override|readonly|get|set|async|export|default)\s+)*[*#]?"
)
_BODY_RE = re.compile(r"\s*(?::\s*[\w<>\[\]|&. ,]{1,160})?\s*[{;]")


def _defines(call: Call) -> bool:
    """True where a name is being given its meaning here, as in `async hkdf(key, salt) { ... }`."""
    bare = call.source.bare
    if call.source.language.arrow_member and _constructor(call):
        return True
    if call.index or len(call.parts) > 1:
        return False
    if _DEFINES_RE.search(bare[max(0, call.start - 40) : call.start]):
        return True
    if call.open_paren is None or not call.source.language.methods:
        return False
    newline = bare.rfind("\n", max(0, call.start - 200), call.start)
    if newline < 0 or not _MODIFIERS_RE.fullmatch(bare, newline + 1, call.start):
        return False
    args = call.args()
    close = (
        args[-1].start + len(args[-1].text) if args else bare.find(")", call.open_paren, call.open_paren + 80)
    )
    after = _BODY_RE.match(bare, close + 1) if close > 0 else None
    return bool(after) and after.group().strip() != ";"


def _constructor(call: Call) -> bool:
    """`CSHA1::CSHA1() {`, or `CSHA1();` inside `class CSHA1 {`: how C++ writes a constructor."""
    if len(call.parts) > 1:
        return call.parts[-1] == call.parts[-2]
    bare = call.source.bare
    line = bare[max(bare.rfind("\n", max(0, call.start - 80), call.start), 0) : call.start]
    opening = call.open_paren or call.start
    return (
        call.parts[-1] in call.source.classes()[1]
        and re.match(r"\([^()]{0,200}\)\s*[;:{=]", bare[opening : opening + 240]) is not None
        and re.fullmatch(r"\s*(?:(?:explicit|inline|constexpr)\s+)*~?", line) is not None
    )


_REFUSED_RE = re.compile(
    r"(?i)\b\w{0,60}(?:unsupported|disallowed|forbidden|denied|deny|blocked|banned|rejected|prohibited)\w{0,60}"
    r"[^;{}()=:\n]{0,60}(?::?=(?!=)|:)"
)


def _refused(source: Source, start: int) -> bool:
    """True in a list named for what it turns away: `unsupportedProtocols = map[...]{ ... }`."""
    if source._refusals is None:
        source._refusals = [match.end() for match in _REFUSED_RE.finditer(source.bare)]
    index = bisect_right(source._refusals, start) - 1
    if index < 0 or start - source._refusals[index] > 2000:
        return False
    depth = 0
    for mark in _MARK_RE.finditer(source.bare, source._refusals[index], start):
        if mark.group() in "([{":
            depth += 1
        elif mark.group() == ";":
            if depth == 0:
                return False
        else:
            depth -= 1
            if depth < 0:
                return False
    return depth > 0


_MARK_RE = re.compile(r"[()\[\]{};]")
_COMPARED_BEFORE_RE = re.compile(
    r"(?:[=!]==?|\b(?:is(?:\s+not)?|or|unless|if)\s|\bdefined\?\s*\(?"
    r"|\b(?:equals\w*|strn?(?:case)?cmp\w*|memcmp|contains\w*|includes|indexOf|in_array"
    r"|\w*(?:[Ii]s|[Hh]as|[Ss]upports)[A-Z]\w*)\s*\([^()]*)"
    r"\s*(?:[\w.]{1,40}\()?\s*$"
)
_COMPARED_AFTER_RE = re.compile(r"\)?\s*(?:[=!]==?|\.equals\w*\s*\(|or\s)")
_ARM_AFTER_RE = {
    "": re.compile(r"\s*(?:when\b[^;{}\n]{0,120})?=>"),
    "|": re.compile(r"\s*(?:\|\s*[\w:.]{1,80}\s*){0,20}(?:if\b[^;{}\n]{0,120})?=>"),
    ",": re.compile(r"\s*(?:,\s*[\w:.]{1,80}\s*){0,20}=>"),
    ":": re.compile(r"\s*:(?!=)(?!\s*true\b)"),
}
_GO_SET_RE = re.compile(r"\]struct\s*\{\s*\}\s*$")
_CASE_RE = re.compile(r"\b(?:case|when)\s(?:[\w:., \t(]|(?<=,)\r?\n)*$")


def _only_compared(source: Source, start: int, end: int) -> bool:
    """True where a name is only looked at: `alg == RS256`, `case RS256:`, `RS256 => ...`.

    That code asks which algorithm it was given. The place that chose it is what counts.
    """
    bare = source.bare
    if _COMPARED_BEFORE_RE.search(bare[max(0, start - 120) : start]) or _COMPARED_AFTER_RE.match(bare, end):
        return True
    if _refused(source, start):
        return True
    arms = source.language.match_arms
    if arms is not None and _ARM_AFTER_RE[arms].match(bare, end):
        # A Go set is a map to nothing, `map[Alg]struct{}{RS256: {}}`, and its keys are a choice.
        opening = source._block_around(start)[0] if arms == ":" else -1
        return opening < 0 or _GO_SET_RE.search(bare[max(0, opening - 40) : opening]) is None
    before = bare[max(0, start - 400) : start]
    return bool(_CASE_RE.search(re.split(r"[;{}]|(?<!:):(?!:)|->|=>", before)[-1]))


def _keys_a_table(source: Source, literal: re.Match[str]) -> bool:
    """`{ "curve25519-sha256": "x25519" }` says what belongs to a name. It offers nothing."""
    return bool(
        re.match(r"\s*(?::(?!:)|=>)(?!\s*true\b)", source.bare[literal.end() : literal.end() + 40])
        and re.search(r"[{,\[(]\s*$", source.bare[max(0, literal.start() - 200) : literal.start()])
    )


def scan_api_calls(
    text: str, language: Language, include_tests: bool = False
) -> Iterable[tuple[int, Hit, str]]:
    """Yield (line, hit, what was called) for every recognised use of cryptography."""
    relevant = language.relevant is None or language.relevant.search(text) is not None
    if not relevant and not _KEX_HINT_RE.search(text):
        return
    source = Source(text, language)
    if language.inline_tests is not None and not include_tests:
        source.leave_out(language.inline_tests)
    if _KEX_HINT_RE.search(source.code):
        for literal in _STRING_RE.finditer(source.code):
            if _only_compared(source, literal.start(), literal.end()) or _keys_a_table(source, literal):
                continue
            for name, primitive in ssh_kex_in_string(literal.group()[1:-1]):
                yield source.line_of(literal.start()), Hit(primitive, "SSH key exchange"), name
    if not relevant:
        return
    language.imports(source)
    if language.import_statement is not None:
        source.bare = language.import_statement.sub(lambda m: _spaces(m.group()), source.bare)
    wanted = {
        name for name in set(_PART_RE.findall(source.bare)) if name in source.aliases or language.lookup(name)
    }

    for parts, starts, open_paren, end in _chains(source, wanted):
        if parts[0] in source.aliases:
            replaced = source.aliases[parts[0]].split(".")
            starts = [starts[0]] * len(replaced) + starts[1:]
            parts = [*replaced, *parts[1:]]
        for index in range(len(parts)):
            # The arguments belong to the end of the chain: `SHA256.HashData(data)`.
            call = Call(source, parts, index, starts[index], open_paren, end, starts[0])
            rule = next((r for r in language.lookup(parts[index]) if _applies(r, call)), None)
            if rule is None:
                continue
            asked = (
                parts[-1] in ("equals", "equalsIgnoreCase")
                or open_paren is None
                and _only_compared(source, starts[0], end)
            )
            if asked or _defines(call):
                break
            for hit in rule.hits(call):
                if hit.note == TLS_SUITE:  # a list of twenty suites is one setting
                    if hit.primitive in source._suites:
                        continue
                    source._suites.add(hit.primitive)
                position = starts[index] if hit.at is None else hit.at
                if not (
                    rule.parameter_only and (source.consumed(position) or _keys_a_mac(source, starts[0]))
                ):
                    yield source.line_of(position), hit, _shown(parts, index)
            break


_MAC_TYPE_RE = re.compile(r"\b(?:HMAC|Hmac|SimpleHmac|HKDF|Hkdf|Pbkdf2)(?:::)?<\s*$")


def _keys_a_mac(source: Source, start: int) -> bool:
    """The hash in `HMAC<Insecure.SHA1>` is part of the MAC."""
    return bool(_MAC_TYPE_RE.search(source.bare[max(0, start - 24) : start]))


_BARE_CALL_RE = re.compile(r"[ \t]+[@\w\"':]")
_TYPE_ALIAS_RE = re.compile(r"\s*(?:pub(?:\([^)]*\))?\s+)?type\s")
_TYPE_CALLED_RE = re.compile(r"[\w\s,:<>]{0,80}>\s*(?:::\s*\w+\s*)?\(|[\w\s,:<>]{0,80}>::")


def _applies(rule: Rule, call: Call) -> bool:
    if rule.after is not None and call.previous not in rule.after:
        return False
    if rule.before is not None and call.following not in rule.before:
        return False
    if rule.package is not None:
        path = call.source.packages.get(call.previous, "")
        if not path or not rule.package.fullmatch(path):
            return False
    if rule.parameter:
        bare = call.source.bare
        inside = bare[max(0, call.chain_start - 2) : call.chain_start].rstrip()[-1:] in ("<", ",")
        if not (
            inside and call.index == len(call.parts) - 1 and bare[call.after : call.after + 1] in (">", ",")
        ):
            return False
        # `type Ctr = Ctr128BE<Aes256>` and `Ctr::<Aes256>::new(...)`, and not the type of a field.
        start = max(0, call.start - 200)
        line = bare[bare.rfind("\n", start, call.start) + 1 or start : call.start]
        if not (_TYPE_ALIAS_RE.match(line) or _TYPE_CALLED_RE.match(bare, call.after)):
            return False
    if rule.called:
        ends_here = call.index == len(call.parts) - 1
        called = call.open_paren is not None or (
            call.source.language.bare_calls and _BARE_CALL_RE.match(call.source.bare, call.after)
        )
        if not called or not (ends_here or rule.before is not None):
            return False
    return not (
        call.index == 0 and call.source.language.declares and _is_declaration(call.source, call.start)
    )


def _shown(parts: list[str], index: int) -> str:
    """The part of a long dotted name that a reader needs to recognise the call."""
    return ".".join(parts[max(0, index - 1) : index + 2][-3:])
