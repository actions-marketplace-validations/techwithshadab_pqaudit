"""Find calls to cryptographic libraries in languages pqaudit has no parser for.

This is not a compiler. It reads a file once as a stream of names, looks each one up in the
tables in `pqaudit.rules`, and works out the algorithm from the arguments. Three things that
defeat a plain text search are handled:

- renamed imports: `import stdaes "crypto/aes"`, `const { createHash: h } = require("crypto")`
- constants and variables: `static final String ALG = "DES";` used further down
- wrappers: `cipher(String alg) { Cipher.getInstance(alg) }` called as `cipher("DES")`, reported
  where the algorithm is named, since that is the line someone has to change

In Java, Kotlin, Go, JavaScript and TypeScript the constants and wrappers may be in other files:
`pqaudit.project` finds them. What it cannot see: algorithms read from a file or built at run
time. The accuracy page states how often that matters.
"""

from __future__ import annotations

from bisect import bisect_left, bisect_right
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
import re
from typing import TYPE_CHECKING

from .algnames import constant_name, parse_cipher_list, parse_jose
from .project import Place, Project, Type, enum_constants, find_types
from .ssh import ssh_kex_in_string

if TYPE_CHECKING:
    from .rules.core import Language, Rule

__all__ = ["Arg", "Call", "Found", "Hit", "Place", "prepare", "scan_api_calls"]

# What an argument can be: each string with where to report it, or None for the call itself.
Found = list[tuple[str, "int | Place | None"]]

TLS_SUITE = "TLS cipher suite"
RSA_SUITE = "RSA key exchange in a TLS cipher suite"
_MAX_ARGS_CHARS = 1500
_MAX_WRAPPER_CALLS = 200
_MAX_STRINGS = 200  # one argument can stand for
_MAX_CONSTANTS = 8  # of an enum. A longer one lists what is possible and chooses nothing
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
    at: int | Place | None = None


@dataclass(frozen=True)
class Arg:
    """One argument of a call, as written, and where it starts."""

    text: str
    start: int


@dataclass
class Function:
    name: str
    params: list[tuple[str, str]]  # (name, default literal)
    start: int
    body: int
    end: int
    parent: int = -1  # index of the function around this one
    opens: int = -1  # the parenthesis before the parameters


@dataclass
class Source:
    """A source file with comments, and then strings, blanked out. Offsets never change."""

    text: str
    language: Language
    code: str = ""
    bare: str = ""
    name: str = ""  # of the file, in the project
    project: Project = field(default_factory=Project)
    aliases: dict[str, str] = field(default_factory=dict)
    packages: dict[str, str] = field(default_factory=dict)
    _lines: list[int] = field(default_factory=list)
    _values: dict[str, list[Arg]] | None = None
    _outside: dict[str, list[Arg]] = field(default_factory=dict)
    _functions: list[Function] | None = None
    _passed: dict[tuple[int, int], Found] = field(default_factory=dict)
    _consumed: list[tuple[int, int]] = field(default_factory=list)
    _suites: set[tuple[str, str]] = field(default_factory=set)
    _refusals: list[int] | None = None  # where a list of refused algorithms begins
    _blocks: tuple[list[int], list[int], list[int]] | None = None
    # Indexes, so that a file with ten thousand functions is read once and not ten thousand times.
    _strings: dict[tuple[int, str, int], Found] = field(default_factory=dict)
    _calls: dict[str, list[int]] | None = None
    _classes: tuple[set[str], set[str]] | None = None
    _types: list[Type] | None = None
    _type_starts: list[int] = field(default_factory=list)
    _by_name: dict[str, list[Function]] | None = None
    _openings: set[int] = field(default_factory=set)
    _declared: dict[str, set[str]] = field(default_factory=dict)
    _words: set[str] | None = None
    _imports: list[tuple[set[str], str]] | None = None

    def __post_init__(self) -> None:
        self.code, self.bare = _blank_comments_and_strings(self.text, self.language)
        if self.language.dot_joins:
            self.bare = self.bare.replace(".", "+")
        if not self.language.arrow_member:
            self.bare = self.bare.replace("->", "=>")
        self._lines = [m.start() for m in re.finditer("\n", self.text)]

    def forget(self) -> None:
        """Drop what was worked out, but keep what was read."""
        for memory in (self._strings, self._passed, self._consumed, self._suites):
            memory.clear()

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

    def functions(self) -> list[Function]:
        if self._functions is None:
            self._functions = _find_functions(self)
        return self._functions

    def enclosing(self, position: int) -> list[Function]:
        """The functions around a position, innermost first."""
        functions = self.functions()
        index = bisect_right(functions, position, key=lambda f: f.start) - 1
        around: list[Function] = []
        while index >= 0 and len(around) < 20:
            if position < functions[index].end:
                around.append(functions[index])
            index = functions[index].parent
        return around

    def strings(self, arg: Arg, depth: int = 0) -> Found:
        """Work out which strings an argument can be: [(string, position to report or None)]."""
        key = (arg.start, arg.text, depth)
        if key not in self._strings:
            self._strings[key] = self._read_strings(arg, depth)[:_MAX_STRINGS]
        return self._strings[key]

    def _read_strings(self, arg: Arg, depth: int) -> Found:
        text = arg.text.strip()
        if self.language.family:
            text = text.rstrip(",")
        unwrapped = _SAME_NAME_RE.fullmatch(text)
        if unwrapped:
            inside = unwrapped["a"] or unwrapped["b"]
            return (
                self.strings(Arg(inside, arg.start + arg.text.index(inside)), depth + 1) if depth < 4 else []
            )
        if self.language.family and depth < 5:
            joined = self._joined(arg, depth)
            if joined is not None:
                return [(joined, None)] if joined else []
        literals = list(_STRING_RE.finditer(text))
        if literals:
            values = [_INTERPOLATED_RE.sub("", m.group()[1:-1]) for m in literals[:6]]
            rest = _STRING_RE.sub("", text)
            if not rest.strip(" \t\r\n+.&()"):  # "AES" or "AES" + "/GCM/NoPadding"
                values = ["".join(values)]
            elif _JOINED_RE.search(_STRING_RE.sub('""', text)):  # "aes-" + bits + "-cbc"
                values = ["".join(values)]
            elif not _CHOICE_RE.search(rest):  # alg.sub("RS", "SHA") does not name an algorithm
                return self._returned(arg, text, depth)
            # What is left of "SHA" + bits says nothing about which SHA it is.
            return [(v, None) for v in values if not re.fullmatch(r"(?i)sha3?[-_]?", v) or v == text[1:-1]]
        if depth > 3 + 2 * bool(self.language.family) or len(text) > 120:
            return []
        if text.endswith(")"):
            found = self._returned(arg, text, depth)
            if found:
                return found
        if not _NAME_RE.fullmatch(text):
            return []
        names = [name.lstrip("$") for name in _PART_RE.findall(text.partition(" as ")[0])]
        return self._named(names, arg.start, depth)

    def _joined(self, arg: Arg, depth: int) -> str | None:
        """`KIND + "/CBC/" + PADDING` and `"$KIND/$MODE"` put together, or None for anything else."""
        begin = arg.start + len(arg.text) - len(arg.text.lstrip())
        end = arg.start + len(arg.text.rstrip().rstrip(","))
        for _ in range(8):  # a value that goes on in the next line
            if self.bare[end - 1 : end] != "+":
                break
            line = _LINE_RE.match(self.bare, end)
            end = line.end() if line else len(self.bare)
        pieces: list[tuple[int, int]] = []
        depth_now, start = 0, begin
        if "+" in self.bare[begin:end]:
            for mark in _PLUS_RE.finditer(self.bare, begin, end):
                if mark.group() == "+":
                    if depth_now == 0:
                        pieces.append((start, mark.start()))
                        start = mark.end()
                else:
                    depth_now += 1 if mark.group() in "([{" else -1
        pieces.append((start, end))
        template = self.language.template
        if len(pieces) == 1 and not (template and template.search(arg.text)) or len(pieces) > 12:
            return None
        known = ""
        for first, last in pieces:
            piece = self.code[first:last].strip()
            if not _STRING_RE.fullmatch(piece):
                known += self._only_string(piece, first, depth)
            elif template:
                known += template.sub(
                    lambda m, at=first: self._only_string(m[m.lastindex or 0], at, depth), piece[1:-1]
                )
            else:
                known += piece[1:-1]
        named = _HASH_WITH_RE.fullmatch(known)  # "SHA1with" + key.getAlgorithm()
        known = named[1] if named else known
        return "" if re.fullmatch(r"(?i)sha3?[-_]?|[\W_]*", known) else known

    def _only_string(self, text: str, start: int, depth: int) -> str:
        """The one string a name stands for, or nothing when there are more."""
        values = {value for value, _ in self.strings(Arg(text, start), depth + 1)}
        return values.pop() if len(values) == 1 else ""

    def _returned(self, arg: Arg, text: str, depth: int) -> Found:
        """What a method gives back, where the argument is a call of one."""
        called = _CALL_RE.match(text) if self.language.family else None
        if called is None or not text.endswith(")"):
            return []
        opened = arg.start + len(arg.text) - len(arg.text.lstrip()) + called.end() - 1
        closed = self.args(opened)
        last = closed[-1].start + len(closed[-1].text) if closed else opened + 1
        if (
            self.bare[last:].lstrip()[:1] != ")"
            or self.bare[last : arg.start + len(arg.text)].strip(" \t\r\n,") != ")"
        ):
            return []
        return self.project.returned(self, _PART_RE.findall(called[0]), depth)

    def _named(self, chain: list[str], position: int, depth: int) -> Found:
        name = chain[-1]
        known = self.values().get(name, [])
        stop = bisect_right(known, position - 1, key=lambda v: v.start)
        if stop and position < known[stop - 1].start + len(
            known[stop - 1].text
        ):  # factory = get(kdf.factory)
            stop -= 1
        inside = len(chain) == 1 or not self.language.family
        for function in self.enclosing(position):
            first = bisect_right(known, function.body, key=lambda v: v.start)
            if first < stop:
                return self._all(known[max(first, stop - 4) : stop], depth)
            for index, (parameter, default) in enumerate(function.params):
                if parameter == name and inside:
                    return [
                        *self.from_callers(function, index, depth),
                        *([(default, None)] if default else []),
                    ]
        if name not in self._outside:
            self._outside[name] = [v for v in known if not self.enclosing(v.start)] or known
        outside = self._outside[name]
        found = self._all(self._in_scope(outside, position)[-4:], depth) or self._all(outside[-4:], depth)
        if not found and self.language.family:
            found = self._elsewhere(chain, position, depth)
        # A constant that is in no file here still says what it is: `KeyProperties.DIGEST_SHA256`.
        return found or [(value, None) for value in constant_name(name)]

    def _elsewhere(self, chain: list[str], position: int, depth: int) -> Found:
        """What a name stands for that no variable in this file explains."""
        name = chain[-1]
        if len(chain) == 1 or chain[-2] in ("this", "self"):
            owner = self.type_at(position)
            held = self.constructor_parameter(owner, name) if owner else None
            if held:
                default = held[0].params[held[1]][1]
                return [*self.from_callers(*held, depth), *([(default, None)] if default else [])]
        found = self.project.constant(self, chain, position, depth)
        return found or (self.project.property(self, chain, depth) if len(chain) > 1 else [])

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
        starts, ends, parents = self.blocks()
        index = bisect_right(starts, position) - 1
        for _ in range(200):
            if index < 0:
                break
            if position < ends[index]:
                return starts[index], ends[index]
            index = parents[index]
        return -1, len(self.bare) + 1

    def blocks(self) -> tuple[list[int], list[int], list[int]]:
        """Where each `{ ... }` starts and ends, and which one is around it."""
        if self._blocks is None:
            self._blocks = _find_blocks(self.bare)
        return self._blocks

    def _all(self, values: list[Arg], depth: int) -> Found:
        return [found for value in values for found in self.strings(value, depth + 1)]

    def from_callers(self, function: Function, index: int, depth: int) -> Found:
        """What callers pass for a parameter, reported where they pass it."""
        key = (function.start, index)
        if key not in self._passed:
            self._passed[key] = []  # stops a function that calls itself
            found: Found = []
            builds = self.constructs(function) if self.language.family else None
            calls = self.calls_to(builds.name if builds else function.name)
            if builds or function.name in self.classes()[0]:  # a constructor, also called as `this(...)`
                calls = sorted([*calls, *self.calls_to("this")])
            if builds and builds.kind == "enum":
                constants = enum_constants(self, builds)
                calls = [opened for _, opened in constants] if len(constants) <= _MAX_CONSTANTS else []
            for open_paren in calls[:_MAX_WRAPPER_CALLS]:
                if function.start <= open_paren < function.end or self.defines(open_paren):
                    continue
                arg = self.argument(self.args(open_paren), function, index)
                if arg is not None:
                    start = arg.start + len(arg.text) - len(arg.text.lstrip())
                    found += [
                        (value, start if at is None else at) for value, at in self.strings(arg, depth + 1)
                    ]
            if self.language.family and not self.is_private(function):
                found += self.project.passed(self, function, index, depth)
            self._passed[key] = found
        return self._passed[key]

    def argument(self, args: list[Arg], function: Function, index: int) -> Arg | None:
        """The argument for one parameter, by its place or, in Kotlin, by its name."""
        if self.language.named_arguments:
            by_name = False
            for arg in args:
                match = _NAMED_ARGUMENT_RE.match(arg.text)
                if match:
                    by_name = True
                    if match[1] == function.params[index][0]:
                        return Arg(arg.text[match.end() :], arg.start + match.end())
            if by_name and (index >= len(args) or _NAMED_ARGUMENT_RE.match(args[index].text)):
                return None
        return args[index] if index < len(args) else None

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

    # -- types, and what a file knows of others ---------------------------------------------

    def types(self) -> list[Type]:
        if self._types is None:
            self._types = find_types(self)
            self._type_starts = [one.start for one in self._types]
        return self._types

    def type_at(self, position: int) -> Type | None:
        """The innermost class, enum or object around a position."""
        types = self.types()
        index = bisect_right(self._type_starts, position) - 1
        for _ in range(50):
            if index < 0:
                break
            if position <= types[index].end:
                return types[index]
            index = types[index].parent
        return None

    def parameters(self, start: int, end: int) -> list[tuple[str, str]]:
        """Read the parameters of a function or class that are written between two positions."""
        written = _GENERICS_RE.sub("", self.code[start:end])
        return [_parameter(part, self.language) for part in _split(_ANNOTATION_RE.sub("", written))]

    def functions_called(self, name: str) -> list[Function]:
        if self._by_name is None:
            self._by_name = {}
            for function in self.functions():
                self._by_name.setdefault(function.name, []).append(function)
        return self._by_name.get(name, [])[:20]

    def defines(self, open_paren: int) -> bool:
        """True where the parenthesis opens the parameters of a definition, not the arguments of a call."""
        if not self._openings:
            self._openings = {-1, *(function.opens for function in self.functions())}
            self._openings.update(match.end() - 1 for match in _CLASS_HEADER_RE.finditer(self.bare))
        return open_paren in self._openings

    def is_private(self, function: Function) -> bool:
        line = self.bare.rfind("\n", 0, max(function.opens, 0)) + 1
        return re.search(r"\bprivate\b", self.bare[line : max(function.opens, line)]) is not None

    def is_method(self, function: Function) -> bool:
        """Go: `func (s *Service) Hash(...)` belongs to a type, `func Hash(...)` to its package."""
        return (
            self.language.family != "go"
            or re.match(r"func\s*\(", self.bare[function.start : function.start + 20]) is not None
        )

    def constructs(self, function: Function) -> Type | None:
        """The class a function builds, if it is a constructor."""
        owner = self.type_at(function.start)
        named = function.name == (
            "constructor" if self.language.family == "js" else owner.name if owner else ""
        )
        return owner if named and self.language.family != "go" else None

    def constructor_parameter(self, owner: Type, name: str) -> tuple[Function, int] | None:
        """The constructor of a class, and which of its parameters a field gets its value from."""
        for index, (parameter, _) in enumerate(owner.params):
            if parameter == name:
                return Function(owner.name, list(owner.params), owner.start, owner.start, owner.start), index
        explicit = [
            function
            for function in self.functions_called(
                "constructor" if self.language.family == "js" else owner.name
            )
            if owner.start < function.start < owner.end
        ]
        for function in explicit:
            names = [parameter for parameter, _ in function.params]
            for value in self.values().get(name, []):
                if function.body <= value.start < function.end:
                    words = _PART_RE.findall(value.text)
                    if words and words[-1] in names:
                        return function, names.index(words[-1])
            if self.language.family == "js" and name in names:
                index = names.index(name)
                if re.search(
                    rf"\b(?:private|public|protected|readonly)\s+{re.escape(name)}\b",
                    self.bare[function.opens : function.body],
                ):
                    return function, index
        if (
            self.language.family == "jvm"
            and not explicit
            and _WRITES_CONSTRUCTOR_RE.search(self._before(owner))
        ):
            fields = [m[1] for m in _FINAL_FIELD_RE.finditer(self.bare, owner.start, owner.end)]
            if name in fields:
                params = [(one, "") for one in fields]
                return Function(owner.name, params, owner.start, owner.start, owner.start), fields.index(name)
        return None

    def writes_getters(self, owner: Type) -> bool:
        """Lombok adds `getName()` to a class that is marked for it, or that marks a field."""
        return (
            re.search(r"@(?:Getter|Data|Value)\b", self._before(owner) + self.bare[owner.start : owner.end])
            is not None
        )

    def _before(self, owner: Type) -> str:
        """The annotations and modifiers in front of a class."""
        return re.split(r"[;{}]", self.bare[max(0, owner.start - 800) : owner.start])[-1]

    def returns(self, function: Function) -> list[Arg]:
        """What a function gives back: each `return`, or the expression that is its body."""
        if self.bare[function.body - 1 : function.body] != "{":
            return [Arg(self.code[function.body : function.end], function.body)]
        ends = ";" if self.language.label == "Java" else ";\n"
        found = []
        for match in re.finditer(
            rf"\breturn\b[ \t]*([^{ends}]{{1,300}})", self.bare[function.body : function.end]
        ):
            start = function.body + match.start(1)
            if self.enclosing(start)[:1] == [function]:
                found.append(Arg(self.code[start : function.body + match.end(1)], start))
        return found

    def objects(self, arg: Arg, depth: int = 0) -> list[tuple[str, Source, int, int | Place | None]]:
        """The object literals an argument can be: text, the file they are in, where, and where to report them."""
        text = arg.text.strip()
        begin = arg.start + len(arg.text) - len(arg.text.lstrip())
        if text.startswith("{"):
            return [(text, self, begin, None)]
        chain = _PART_RE.findall(text)
        if depth > 3 or not _NAME_RE.fullmatch(text):
            return []
        name = chain[-1]
        known = [
            v
            for v in self.values().get(name, [])
            if v.start + len(v.text) <= begin or not self.enclosing(v.start)
        ]
        inline = [v for v in known if v.text.startswith("{")]
        if inline:
            return [(self.block_text(inline[-1].start), self, inline[-1].start, None)]
        for function in self.enclosing(begin):
            for index, (parameter, _) in enumerate(function.params):
                if parameter == name and len(chain) == 1:
                    return self.project.passed_objects(self, function, index, depth)
        return [(found, other, start, None) for found, other, start in self.project.objects(self, chain)]

    def before_call(self, open_paren: int, name: str) -> str:
        """What is written in front of the name that is called here."""
        text = self.bare[max(0, open_paren - len(name) - 90) : open_paren]
        return text[: text.rfind(name)]

    def block_text(self, start: int) -> str:
        """An object literal from its `{` to its `}`."""
        opened = self.code.find("{", start)
        starts, ends, _ = self.blocks()
        index = bisect_left(starts, opened)
        end = ends[index] if index < len(starts) and starts[index] == opened else opened
        return self.code[opened : min(end + 1, opened + _MAX_ARGS_CHARS)]

    def words(self) -> set[str]:
        if self._words is None:
            self._words = set(_PART_RE.findall(self.bare))
        return self._words

    def declared(self, name: str) -> set[str]:
        """The types a variable is declared with anywhere in the file: `Cipher c`, `c: Cipher`, `c = new Cipher()`."""
        if name not in self._declared:
            here = re.escape(name)
            self._declared[name] = {
                word
                for match in re.finditer(
                    rf"\b([A-Z][\w$]*)(?:<[^;(){{}}]{{0,80}}>)?(?:\[\])?[ \t]+{here}\b(?=\s*[,;=):])"
                    rf"|(?<![\w$]){here}\s*\??:\s*(?:readonly\s+)?([A-Z][\w$]*)"
                    rf"|(?<![\w$]){here}\s*=\s*(?:new\s+)?([A-Z][\w$]*)\s*[(<]",
                    self.bare,
                )
                for word in match.groups()
                if word
            }
        return self._declared[name]

    @property
    def folder(self) -> str:
        return self.name.rpartition("/")[0]

    @property
    def package(self) -> str:
        match = re.search(r"(?m)^\s*package\s+([\w.]+)", self.code)
        return match[1] if match else ""

    def import_of(self, name: str) -> str:
        """Java and Kotlin: the full name behind an imported one."""
        match = re.search(rf"(?m)^\s*import\s+(?:static\s+)?([\w.]+\.{re.escape(name)})\s*(?:;|$)", self.code)
        return match[1] if match else ""

    def imports_all_of(self, name: str) -> bool:
        return re.search(rf"(?m)^\s*import\s+(?:static\s+)?{re.escape(name)}\.\*", self.code) is not None

    def modules_of(self, name: str) -> list[str]:
        """JavaScript: the paths a name is imported from."""
        if self._imports is None:
            self._imports = [
                (set(_PART_RE.findall(match["a"] or match["b"] or "")), match["from"] or match["require"])
                for match in _JS_IMPORT_RE.finditer(self.code)
            ]
        return [path for names, path in self._imports if name in names]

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

    def strings(self, index: int) -> Found:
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
_CLASS_HEADER_RE = re.compile(rf"\b(?:class|record)\s+{_IDENT}\s*(?:<[^<>]{{0,200}}>\s*)?\(")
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

_LINE_RE = re.compile(r"\s*[^\n]{0,200}?(?=\s*(?:[;\n]|$))")
_PLUS_RE = re.compile(r"[+()\[\]{}]")
_CALL_RE = re.compile(rf"{_IDENT}(?:\s*(?:\.|\?\.|!!\.|::)\s*{_IDENT})*\s*\(")
_HASH_WITH_RE = re.compile(r"(?i)((?:sha3?-?\d+(?:-\d+)?|md[245]))with")
_NAMED_ARGUMENT_RE = re.compile(rf"\s*({_IDENT})\s*=(?!=)\s*")
_ANNOTATION_RE = re.compile(r"@(?:\w+:)?\w+(?:\([^()]{0,200}\))?")
_WRITES_CONSTRUCTOR_RE = re.compile(r"@(?:RequiredArgsConstructor|AllArgsConstructor|Data|Value)\b")
_FINAL_FIELD_RE = re.compile(rf"\bprivate\s+final\s+[\w<>\[\].]+\s+({_IDENT})\s*;")
_JS_IMPORT_RE = re.compile(
    r"\bimport\s+(?P<a>[^;'\"()]{1,3000}?)\s+from\s+[\"'](?P<from>[^\"'\n]{1,200})[\"']"
    r"|\b(?:const|let|var)\s+(?P<b>[^=;()]{1,2000}?)=\s*(?:await\s+)?(?:require|import)\(\s*[\"'](?P<require>[^\"'\n]{1,200})[\"']"
)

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


def _find_functions(source: Source) -> list[Function]:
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

    found: list[Function] = []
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
                Function(
                    name,
                    [p for p in params if p[0] != "self"],
                    match.start(),
                    match.end(),
                    end,
                    opens=source.bare.rfind("(", match.start("name"), match.start("params") + 1),
                )
            )

    found.sort(key=lambda f: (f.start, -f.end))
    around: list[int] = []
    for index, function in enumerate(found):
        while around and found[around[-1]].end <= function.start:
            around.pop()
        function.parent = around[-1] if around else -1
        around.append(index)
    return found


def _split(text: str) -> list[str]:
    """Split a list of parameters at its commas, but not inside brackets."""
    depth, start = 0, 0
    parts: list[str] = []
    for mark in _DELIM_RE.finditer(text):
        if mark.group() == ",":
            if depth == 0:
                parts.append(text[start : mark.start()])
                start = mark.end()
        else:
            depth += 1 if mark.group() in "([{" else -1
    return [*parts, text[start:]] if text[start:].strip() else parts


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
    depth, opened = 0, False
    for mark in _MARK_RE.finditer(source.bare, source._refusals[index], start):
        if mark.group() in "([{":
            depth += 1
            opened = True
        elif mark.group() == "\n":  # Go and Kotlin end a statement with the line
            if depth == 0 and opened:
                return False
        elif mark.group() == ";":
            if depth == 0:
                return False
        else:
            depth -= 1
            if depth < 0:
                return False
    return depth > 0


_MARK_RE = re.compile(r"[()\[\]{};\n]")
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
_GO_CASE_RE = re.compile(r"\bcase\s+(?:[\w.]+\(\)\s*,\s*)*$")
_GO_DEFINES_RE = re.compile(r"[ \t]*=[ \t]*&|[ \t]+\*?[A-Z]\w*[ \t]*(?:\n|$)")


def _is_own_or_asked(source: Source, parts: list[str], start: int, end: int) -> bool:
    """`case ecdh.P256():` asks, and in `SigningMethodES384 *SigningMethodECDSA` a library names its own."""
    if _GO_CASE_RE.search(source.bare[max(0, start - 200) : start]):
        return True
    return len(parts) == 1 and _GO_DEFINES_RE.match(source.bare, end) is not None


_KEY_CLOSES_RE = re.compile(r"\s*\]\s*:")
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
    if bare[max(0, start - 1) : start] == "[" and _KEY_CLOSES_RE.match(bare, end):  # { [Alg.RS256]: "RSA" }
        return True
    arms = source.language.match_arms
    if arms is not None and _ARM_AFTER_RE[arms].match(bare, end):
        # A Go set is a map to nothing, `map[Alg]struct{}{RS256: {}}`, and its keys are a choice.
        opening = source._block_around(start)[0] if arms == ":" else -1
        return opening < 0 or _GO_SET_RE.search(bare[max(0, opening - 40) : opening]) is None
    before = bare[max(0, start - 400) : start]
    return bool(_CASE_RE.search(re.split(r"[;{}]|(?<!:):(?!:)|->|=>", before)[-1]))


# `"VersionTLS10": tls.VersionTLS10`, `"X" => X`, `{ "X", X }` and `Map.entry("X", X)`
_NAMED_BEFORE_RE = re.compile(
    r"[\"'`]([\w. -]{1,80})[\"'`]\s*(?::(?!:)|=>|\bto\b)\s*&?$"
    r"|(?:\{|\b(?:put|entry|Pair|make_pair)\()\s*\"([\w. -]{1,80})\"\s*,\s*&?$"
)
_WRAPPED_BEFORE_RE = re.compile(r"(?:\b([A-Z][A-Z0-9_]*)\(\s*\w+\s*\)\s*,\s*)?\b([A-Z][A-Z0-9_]*)\(\s*$")
_WRAPPED_AFTER_RE = re.compile(r"\s*\)\s*,\s*([A-Z][A-Z0-9_]*)\(\s*\w+\s*\)")
_DEFINE_RE = re.compile(r"(?m)^[ \t]*#[ \t]*define[ \t]+(\w+)[^\n]*$")


def _only_names(source: Source, name: str, start: int, end: int) -> bool:
    """True where code turns a name into the constant of that name, so that a user can choose it."""
    before = _NAMED_BEFORE_RE.search(source.code[max(0, start - 120) : start])
    if before and _letters(before[1] or before[2]) == _letters(name):
        return True
    if source.language.label != "C/C++":
        return False
    # `NV(CURL_SSLVERSION_SSLv2), NV(CURL_SSLVERSION_SSLv3),`: a macro makes the pair from one word.
    wrapped = _WRAPPED_BEFORE_RE.search(source.bare[max(0, start - 200) : start])
    if wrapped:
        after = _WRAPPED_AFTER_RE.match(source.bare, end)
        if wrapped[2] == wrapped[1] or after and after[1] == wrapped[2]:
            return True
    # `#define CURL_SSLVERSION_MAX_TLSv1_0 (CURL_SSLVERSION_TLSv1_0 << 16)`: a library defines its own names.
    define = _DEFINE_RE.search(source.bare[max(0, start - 200) : start])
    return define is not None and define[1].split("_")[:2] == name.split("_")[:2] and "_" in name


def _letters(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", name.lower())


def _keys_a_table(source: Source, literal: re.Match[str]) -> bool:
    """`{ "curve25519-sha256": "x25519" }` says what belongs to a name. It offers nothing."""
    return bool(
        re.match(r"\s*(?::(?!:)|=>)(?!\s*true\b)", source.bare[literal.end() : literal.end() + 40])
        and re.search(r"[{,\[(]\s*$", source.bare[max(0, literal.start() - 200) : literal.start()])
    )


def prepare(
    text: str, language: Language, include_tests: bool = False, project: Project | None = None, name: str = ""
) -> Source:
    """Read a file far enough to look things up in it."""
    source = Source(text, language, name=name, project=project or Project())
    if language.inline_tests is not None and not include_tests:
        source.leave_out(language.inline_tests)
    language.imports(source)
    if language.import_statement is not None:
        source.bare = language.import_statement.sub(lambda m: _spaces(m.group()), source.bare)
    return source


def _is_relevant(text: str, language: Language) -> bool:
    if language.relevant_words:
        lowered = text.lower()
        if not any(word in lowered for word in language.relevant_words):
            return False
    return language.relevant is not None and language.relevant.search(text) is not None


def scan_api_calls(
    text: str,
    language: Language,
    include_tests: bool = False,
    project: Project | None = None,
    name: str = "",
    source: Source | None = None,
) -> Iterable[tuple[int | Place, Hit, str]]:
    """Yield (line, hit, what was called) for every recognised use of cryptography.

    With a project, a use can also be in another of its files, and then has a `Place` for a line.
    `source` is the file as `prepare` read it, if it was read before.
    """
    relevant = language.relevant is None or _is_relevant(text, language)
    lists = (
        bool(language.family)
        and any(part in text for part in _LISTED)
        and _LISTED_RE.search(text) is not None
    )
    if not relevant and not lists and not _KEX_HINT_RE.search(text):
        return
    source = source or prepare(text, language, include_tests, project, name)
    if lists:
        yield from _name_lists(source)
    if _KEX_HINT_RE.search(source.code):
        for literal in _STRING_RE.finditer(source.code):
            if _only_compared(source, literal.start(), literal.end()) or _keys_a_table(source, literal):
                continue
            for kex, primitive in ssh_kex_in_string(literal.group()[1:-1]):
                yield source.line_of(literal.start()), Hit(primitive, "SSH key exchange"), kex
    if not relevant:
        return
    wanted = {
        word for word in set(_PART_RE.findall(source.bare)) if word in source.aliases or language.lookup(word)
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
                or language.family == "go"
                and _is_own_or_asked(source, parts, starts[0], end)
                or open_paren is None
                and _only_names(source, parts[-1], starts[0], end)
            )
            if asked or _defines(call):
                break
            for hit in rule.hits(call):
                if hit.note in (TLS_SUITE, RSA_SUITE):  # a list of twenty suites is one setting
                    if (hit.primitive, hit.note) in source._suites:
                        continue
                    source._suites.add((hit.primitive, hit.note))
                position = starts[index] if hit.at is None else hit.at
                if isinstance(position, Place):
                    yield position, hit, _shown(parts, index)
                elif not (
                    rule.parameter_only and (source.consumed(position) or _keys_a_mac(source, starts[0]))
                ):
                    yield source.line_of(position), hit, _shown(parts, index)
            break


_LISTED = ("S256", "S384", "S512", "EdDSA", "ML-DSA-", "TLS_")  # looking for these first is quicker
# JOSE and TLS names that mean nothing else, so a list of them says what a program accepts.
_LISTED_RE = re.compile(
    r"[\"'`](?:(?P<jose>(?:RS|PS|ES|HS)(?:256|384|512)|ES256K|EdDSA|ML-DSA-(?:44|65|87))"
    r"|(?P<suite>TLS_[A-Z0-9_]{2,60}_(?:SHA\d{0,3}|MD5|CCM(?:_8)?)))[\"'`]"
)
_LIST_OPENS_RE = re.compile(
    r"(?:^|[^\w)\]\s\"'`])\s*\[\s*$|[\w\]=]\s*\{\s*$|\b(?:[Ll]ist[Oo]f|List\.of|Set\.of|asList|[Ss]et[Oo]f|arrayOf)\(\s*$"
)


_ALG_KEY_RE = re.compile(r"(?:\b(?:[Aa]lg|\w*Algorithm)|\"alg\")\s*:\s*$")
_ASKS_BEFORE_RE = re.compile(
    r"\b\w*(?:[Cc]ontains|[Ii]ncludes|[Ii]n[Aa]rray)\w*\(\s*(?:[\w.\[\]<>]{0,40}\s*)?$"
)
_ASKS_AFTER_RE = re.compile(r"\s*(?:as\s+const\s*)?\)?\s*\.\s*(?:includes|contains|indexOf|has|some|find)\b")


def _is_asked_about(source: Source, start: int) -> bool:
    """`["HS256", "HS384"].includes(alg)`: a list that is only there to compare something with."""
    depth, opened = 0, -1
    for position in range(start - 1, max(-1, start - 2000), -1):  # the bracket the list starts with
        char = source.bare[position]
        if char in ")]}":
            depth += 1
        elif char in "([{":
            if depth == 0:
                opened = position
                break
            depth -= 1
    if opened < 0:
        return False
    if _ASKS_BEFORE_RE.search(source.bare[max(0, opened - 120) : opened]):
        return True
    depth = 0
    for mark in _DELIM_RE.finditer(source.bare, opened, opened + 4000):
        if mark.group() in "([{":
            depth += 1
        elif mark.group() != ",":
            depth -= 1
            if depth == 0:
                return _ASKS_AFTER_RE.match(source.bare, mark.end()) is not None
    return False


def read_suites(value: str) -> Iterable[Hit]:
    """What the cipher suites in a name or a list use. RSA either signs the handshake or carries the key."""
    for primitive, why in parse_cipher_list(value):
        yield Hit(primitive, RSA_SUITE if why.startswith("RSA key exchange") else TLS_SUITE)


def _name_lists(source: Source) -> Iterable[tuple[int, Hit, str]]:
    """`supported := []string{"RS256", "ES256"}`, and the same with TLS cipher suites."""
    names = list(_LISTED_RE.finditer(source.code))
    for index, literal in enumerate(names):
        start, end = literal.span()
        before = source.bare[max(0, start - 60) : start]
        after = source.bare[end : end + 60].lstrip()[:1]
        follows = index > 0 and source.bare[names[index - 1].end() : start].strip() == ","
        leads = index + 1 < len(names) and source.bare[end : names[index + 1].start()].strip() == ","
        # Go: `jws.Header{Algorithm: "RS256"}` and `"alg": "RS256"`.
        named = (
            literal["jose"]
            and source.language.family == "go"
            and _ALG_KEY_RE.search(source.code[max(0, start - 60) : start])
        )
        if named and not _only_compared(source, start, end):
            for primitive in parse_jose(literal.group()[1:-1]):
                yield source.line_of(start), Hit(primitive, "named as the algorithm"), literal.group()[1:-1]
            continue
        if not (follows or _LIST_OPENS_RE.search(before)) or not (
            leads or after in ("]", "}", ")") or after == "," and follows
        ):
            continue
        if _only_compared(source, start, end) or _keys_a_table(source, literal):
            continue
        if _is_asked_about(source, start):
            continue
        statement = re.split(r"[;{}\n]", source.bare[max(0, start - 400) : start])[-1]
        if re.match(r"\s*(?:case|when)\b", statement):  # case "RS256", "RS384":
            continue
        value = literal.group()[1:-1]
        if literal["jose"]:
            for primitive in parse_jose(value):
                yield source.line_of(start), Hit(primitive, "in a list of algorithms"), value
            continue
        for hit in read_suites(value):
            if (hit.primitive, hit.note) not in source._suites:
                source._suites.add((hit.primitive, hit.note))
                yield source.line_of(start), hit, value


_MAC_TYPE_RE = re.compile(r"\b(?:HMAC|Hmac|SimpleHmac|HKDF|Hkdf|Pbkdf2)(?:::)?<\s*$")


def _keys_a_mac(source: Source, start: int) -> bool:
    """The hash in `HMAC<Insecure.SHA1>` is part of the MAC."""
    return bool(_MAC_TYPE_RE.search(source.bare[max(0, start - 24) : start]))


_BARE_CALL_RE = re.compile(r"[ \t]+[@\w\"':]")
_TYPE_ALIAS_RE = re.compile(r"\s*(?:pub(?:\([^)]*\))?\s+)?type\s")
_TYPE_CALLED_RE = re.compile(r"[\w\s,:<>]{0,80}>\s*(?:::\s*\w+\s*)?\(|[\w\s,:<>]{0,80}>::")


def _applies(rule: Rule, call: Call) -> bool:
    if rule.after is not None and call.previous not in rule.after or rule.last and call.following:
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
