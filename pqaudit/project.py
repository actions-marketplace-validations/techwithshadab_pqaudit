"""Follow the name of an algorithm from one place in a project to another.

`Cipher.getInstance(Specs.TRANSFORMATION)` says nothing on its own. The constant is in another
file, and so are the callers of a helper such as `hash(data, algorithm)`. This module answers
the questions `apiscan` cannot settle inside one function:

- constants: `Specs.CIPHER`, `import { CIPHER } from "./constants"`, `sums.Default`
- helpers: who calls `hash(data, algorithm)`, and with what, in this file or in another
- objects: `new Digester("MD5")` and enum constants such as `OLD("DES/ECB/PKCS5Padding")`
- methods that give back a name: `wrap.getTransformation()`

It still is not a compiler. A name is followed only where imports, packages and declared types
agree, and what comes out has to be the name of an algorithm. A method with more than a few
results is a table of what is possible, and a table chooses nothing.

Files are read once in the normal scan. Only when names stay open are the others searched, and
only the files that asked are looked at again.
"""

from __future__ import annotations

from collections import OrderedDict
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
import posixpath
import re
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .apiscan import Arg, Found, Function, Hit, Source
    from .rules.core import Language

__all__ = ["Place", "Project", "Type", "enum_constants", "find_types", "follow_names"]

_IDENT = r"[A-Za-z_$][\w$]*"
_WORD_RE = re.compile(_IDENT)
_ROUNDS = 4  # how far a name is followed from file to file
_MAX_FILES = 200  # that one name may lead to
_MAX_RESULTS = 3  # that a method may give back before it counts as a table
_MAX_CONSTANTS = 8  # of an enum, for the same reason
_KEEP = 12_000_000  # characters of source held in memory at once


@dataclass(frozen=True)
class Place:
    """A line in a file."""

    file: str
    line: int


@dataclass(frozen=True)
class Type:
    """A class, interface, enum or object, or in JavaScript a constant that holds an object."""

    name: str
    start: int  # of the `{`
    end: int
    kind: str = "class"
    supers: frozenset[str] = frozenset()
    params: tuple[tuple[str, str], ...] = ()  # Kotlin: the constructor that is part of the header
    parent: int = -1


# -- types in one file -------------------------------------------------------------------------

_JAVA_TYPE_RE = re.compile(
    rf"\b(?P<kind>class|interface|enum|record)\s+(?P<name>{_IDENT})(?P<head>[^{{}};]{{0,600}})\{{"
)
_KOTLIN_TYPE_RE = re.compile(rf"\b(?P<kind>enum\s+class|class|interface|object|trait)\s+(?P<name>{_IDENT})")
_KOTLIN_CONSTRUCTOR_RE = re.compile(
    r"\s*(?:<[^<>]{0,200}>)?\s*(?:(?:@\w+|private|internal|protected|public)\s+){0,3}(?:constructor\s*)?"
    r"\((?P<params>(?:[^()]|\([^()]{0,200}\)){0,1500})\)"
)
_KOTLIN_BODY_RE = re.compile(r"\s*(?::(?P<supers>[^{}=;]{1,400}?))?\s*\{")
_NEXT_DECLARATION_RE = re.compile(r"\b(?:class|fun|val|var|object|interface|typealias)\b")
_JS_TYPE_RE = re.compile(
    rf"\b(?P<kind>class|interface|enum|namespace)\s+(?P<name>{_IDENT})(?P<head>[^{{}};()]{{0,400}})\{{"
    rf"|\b(?:const|let|var)\s+(?P<object>{_IDENT})\s*(?::[^=\n]{{1,80}})?=\s*(?:Object\.freeze\(\s*)?\{{"
)
_PROPERTY_RE = re.compile(rf"\b(?:val|var)\s+(?P<name>{_IDENT})")
_MARK_RE = re.compile(rf"@{_IDENT}|{_IDENT}\s*\(|[(){{}};\[\]]")


def find_types(source: Source) -> list[Type]:
    """Every type in a file, in order, each with the one around it."""
    starts, ends, _ = source.blocks()
    closing = dict(zip(starts, ends))
    found: list[Type] = []
    family = source.language.family
    if family == "jvm" and source.language.label == "Kotlin":
        for match in _KOTLIN_TYPE_RE.finditer(source.bare):
            head = _KOTLIN_CONSTRUCTOR_RE.match(source.bare, match.end())
            stop = head.end() if head else match.end()
            body = _KOTLIN_BODY_RE.match(source.bare, stop)
            if body and _NEXT_DECLARATION_RE.search(body["supers"] or ""):
                body = None
            params = source.parameters(head.start("params"), head.end("params")) if head else []
            start = body.end() - 1 if body else stop
            supers = _capitalised(body["supers"] or "") if body else frozenset()
            kind = match["kind"].split()[0]
            found.append(
                Type(
                    match["name"],
                    start,
                    closing.get(start, stop) if body else stop,
                    kind,
                    supers,
                    tuple(params),
                )
            )
    elif family == "jvm":
        for match in _JAVA_TYPE_RE.finditer(source.bare):
            start = match.end() - 1
            supers = _capitalised(match["head"].partition(")")[2] or match["head"])
            params: list[tuple[str, str]] = []
            if match["kind"] == "record" and "(" in match["head"]:
                opened = source.bare.index("(", match.start("head"))
                params = source.parameters(opened + 1, source.bare.rfind(")", opened, start))
            found.append(
                Type(match["name"], start, closing.get(start, start), match["kind"], supers, tuple(params))
            )
    elif family == "js":
        for match in _JS_TYPE_RE.finditer(source.bare):
            start = match.end() - 1
            name, kind = (match["object"], "object") if match["object"] else (match["name"], match["kind"])
            found.append(
                Type(name, start, closing.get(start, start), kind, _capitalised(match["head"] or ""))
            )
    found.sort(key=lambda t: t.start)
    around: list[int] = []
    for index, one in enumerate(found):
        while around and found[around[-1]].end <= one.start:
            around.pop()
        if around:
            found[index] = Type(one.name, one.start, one.end, one.kind, one.supers, one.params, around[-1])
        around.append(index)
    return found


def _capitalised(text: str) -> frozenset[str]:
    return frozenset(word for word in _WORD_RE.findall(text) if word[0].isupper())


def enum_constants(source: Source, one: Type) -> list[tuple[str, int]]:
    """The constants of a Java or Kotlin enum that take arguments: name, and where these open."""
    found: list[tuple[str, int]] = []
    depth = 0
    for mark in _MARK_RE.finditer(source.bare, one.start + 1, min(one.end, one.start + 40_000)):
        text = mark.group()
        if text[0] == "@":
            continue
        if text == ";" and depth == 0:
            break
        if text in (")", "}", "]"):
            depth -= 1
            continue
        if text != ";":
            if depth == 0 and len(text) > 1:
                found.append((text[:-1].rstrip(), mark.end() - 1))
            depth += 1
            if depth > 30 or len(found) > 1000:  # no enum anybody wrote
                break
    return found


# -- a project ---------------------------------------------------------------------------------


@dataclass
class _File:
    path: Path
    language: Language


@dataclass
class Project:
    """The source files of a scan, and where the names in them lead."""

    files: dict[str, _File] = field(default_factory=dict)
    include_tests: bool = False
    asked: dict[str, set[tuple[int, str]]] = field(
        default_factory=dict
    )  # files with open names, and what was found
    _sources: OrderedDict[str, Source] = field(default_factory=OrderedDict)
    _held_now: int = 0
    # (family, kind, name) -> files where a name is used in one of the ways in `_USED_AS`
    _where: dict[tuple[str, str, str], list[str]] = field(default_factory=dict)
    _open: set[tuple[str, str, str]] = field(default_factory=set)
    _busy: set[tuple[object, ...]] = field(default_factory=set)

    def add(self, name: str, path: Path, language: Language) -> None:
        if language.family:
            self.files[name] = _File(path, language)

    # -- finding files -------------------------------------------------------------------------

    def source(self, name: str) -> Source | None:
        """A file of the project, ready to be searched. The ones used last are kept."""
        from .apiscan import prepare

        found = self._sources.get(name)
        if found is None:
            entry = self.files.get(name)
            if entry is None:
                return None
            try:
                text = entry.path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                return None
            found = prepare(text, entry.language, self.include_tests, self, name)
            self._sources[name] = found
            self._held_now += len(text)
            while self._held_now > _KEEP and len(self._sources) > 1:
                self._held_now -= len(self._sources.popitem(last=False)[1].text)
        self._sources.move_to_end(name)
        return found

    def has_open_names(self) -> bool:
        return bool(self._open)

    def _others(self, asking: Source, kind: str, chain: list[str]) -> Iterator[Source]:
        """The other files where a name is used in one of the ways in `_USED_AS`. The first time, it is only noted."""
        name = chain[-1]
        if len(name) < 2 or asking.name not in self.files:
            return
        key = (asking.language.family, kind, name)
        if key not in self._where:
            self._open.add(key)
            self.asked.setdefault(asking.name, set())
            return
        package = asking.packages.get(chain[-2], "") if len(chain) > 1 else ""
        for file in self._where[key]:
            if (
                asking.language.family == "go"
            ):  # its folders say which files can be meant, without reading them
                folder = file.rpartition("/")[0]
                if (
                    name[0].islower()
                    and folder != asking.folder
                    or package
                    and not _ends_with(package, folder)
                ):
                    continue
            if file != asking.name and (source := self.source(file)) is not None:
                yield source

    def search(self) -> None:
        """Look for every open name in all files of its kind."""
        wanted: dict[str, dict[str, list[str]]] = {}
        for family, kind, name in self._open:
            wanted.setdefault(family, {}).setdefault(name, []).append(kind)
            self._where[family, kind, name] = []
        self._open.clear()
        for source in self._sources.values():
            source.forget()  # what was worked out without the answers
        for file, entry in self.files.items():
            names = wanted.get(entry.language.family)
            if not names:
                continue
            try:
                text = entry.path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            for name in names.keys() & set(_WORD_RE.findall(text)):
                for kind in names[name]:
                    found = self._where[entry.language.family, kind, name]
                    if len(found) <= _MAX_FILES and _is_used_as(kind, name, text):
                        found.append(file)
        for key, found in self._where.items():
            if len(found) > _MAX_FILES:  # a name this common says nothing
                self._where[key] = []

    # -- does this name mean that one? ---------------------------------------------------------

    def _reaches(self, asking: Source, other: Source, name: str, owner: Type | None) -> bool:
        """Can a plain `name` in `asking` mean the one that `other` defines (in `owner`)?"""
        family = asking.language.family
        if asking is other:
            return True
        if family == "go":
            return asking.folder == other.folder
        if family == "js":
            return owner is None and self._imports(asking, name, other)
        path = asking.import_of(name)
        if owner is None:  # Kotlin, at the top of a file
            return (
                path == f"{other.package}.{name}"
                if path
                else asking.package == other.package or asking.imports_all_of(other.package)
            )
        if any(owner.name in one.supers for one in asking.types()):
            return True
        return path.endswith(f".{owner.name}.{name}") or asking.imports_all_of(
            f"{other.package}.{owner.name}"
        )

    def _names_type(self, asking: Source, other: Source, qualifier: str, owner: Type | None) -> bool:
        """Can `qualifier` in `asking` be the owner of a name in `other`, or the module itself?"""
        family = asking.language.family
        if family == "go":
            path = asking.packages.get(qualifier, "")
            return bool(path) and bool(other.folder) and _ends_with(path, other.folder)
        if family == "js" and owner is None:
            return asking is not other and self._imports(asking, qualifier, other)
        if owner is None or owner.name != qualifier:
            return False
        if asking is other:
            return True
        if family == "js":
            return self._imports(asking, qualifier, other)
        path = asking.import_of(qualifier)
        if path:
            return path == f"{other.package}.{qualifier}" or path.startswith(f"{other.package}.")
        if asking.package == other.package or asking.imports_all_of(other.package):
            return True
        outer = other.types()[owner.parent].name if owner.parent >= 0 else ""
        return bool(outer) and asking.import_of(outer).startswith(other.package)

    def _imports(self, asking: Source, name: str, other: Source) -> bool:
        """Does a JavaScript file import this name from that other file, or from the index in front of it?"""
        module = _module(other.name)
        for path in asking.modules_of(name):
            if not path.startswith("."):
                if "/" in path and _ends_with(module, re.sub(r"^(?:@[\w-]+|~|src)/", "", _module(path))):
                    return True
                continue
            wanted = _module(posixpath.normpath(posixpath.join(asking.folder, path)))
            if wanted == module:
                return True
            if module.startswith(f"{wanted}/") and any(
                f"{wanted}/index{end}" in self.files for end in _SCRIPTS
            ):
                return True
        return False

    def _object_of(self, asking: Source, other: Source, qualifier: str, owner: Type | None) -> bool:
        """Can the variable `qualifier` hold an object of `owner`, or of something it extends?"""
        if asking.language.family == "go":
            return asking.folder == other.folder or any(
                path.endswith("/" + other.folder.rsplit("/", 1)[-1]) for path in asking.packages.values()
            )
        if owner is None:
            return False
        names = {owner.name, *owner.supers}
        declared = asking.declared(qualifier)
        if declared:
            return not names.isdisjoint(declared)
        return asking is other or not names.isdisjoint(asking.words())

    # -- constants -----------------------------------------------------------------------------

    def constant(self, asking: Source, chain: list[str], position: int, depth: int) -> Found:
        """What `NAME` or `Owner.NAME` is set to in another file."""
        for other, value in self._constants(asking, chain):
            found = other.strings(value, depth + 1)
            if found:
                return self._moved(found, other, asking)
        return []

    def _constants(self, asking: Source, chain: list[str]) -> Iterator[tuple[Source, Arg]]:
        name, qualifier = chain[-1], chain[-2] if len(chain) > 1 else ""
        if qualifier in ("this", "self", "super"):
            return
        for other in self._others(asking, "set", chain):
            for value in other.values().get(name, [])[:4]:
                if other.enclosing(value.start):
                    continue
                owner = other.type_at(value.start - 1)
                if (
                    self._names_type(asking, other, qualifier, owner)
                    if qualifier
                    else self._reaches(asking, other, name, owner)
                ):
                    yield other, value

    def objects(self, asking: Source, chain: list[str]) -> Iterator[tuple[str, Source, int]]:
        """Object literals that a constant in another file holds: text, file and where it starts."""
        for other, value in self._constants(asking, chain):
            if value.text.startswith("{"):
                yield other.block_text(value.start), other, value.start

    # -- callers -------------------------------------------------------------------------------

    def passed(self, source: Source, function: Function, index: int, depth: int) -> Found:
        """What other files pass for a parameter, reported where they pass it."""
        if depth > 5:
            return []
        owner = source.type_at(function.start)
        builds = source.constructs(function)
        name = builds.name if builds else function.name
        found: Found = []
        for other in self._others(source, "call", [name]):
            calls = other.calls_to(name)
            for open_paren in calls[:_MAX_FILES]:
                if self._calls(
                    other, source, open_paren, name, owner, builds is not None, source.is_method(function)
                ):
                    found += self._argument(other, source, open_paren, function, index, depth)
        if builds:
            for other in self._others(source, "extends", [name]):
                for one in other.types():
                    if name in one.supers:
                        for open_paren in other.calls_to("super") + other.calls_to(name):
                            if one.start < open_paren < one.end or other.language.label == "Kotlin":
                                found += self._argument(other, source, open_paren, function, index, depth)
        return list(dict.fromkeys(found))

    def _calls(
        self,
        other: Source,
        source: Source,
        open_paren: int,
        name: str,
        owner: Type | None,
        builds: bool,
        method: bool = True,
    ) -> bool:
        """Does the call that opens here in `other` mean the function that `source` defines?"""
        before = other.before_call(open_paren, name)
        qualifier, joined = _qualifier(before)
        if builds:
            made = before.rstrip().endswith("new") or other.language.label == "Kotlin" and not joined
            return made and owner is not None and self._names_type(other, source, name, owner)
        if other.defines(open_paren):
            return False
        if not joined:
            return self._reaches(other, source, name, owner)
        if qualifier in ("this", "self", "super"):
            return owner is not None and any(owner.name in one.supers for one in other.types())
        if other.language.family == "go" and (qualifier in other.packages or not method):
            return self._names_type(other, source, qualifier, owner)
        if other.language.family == "js" and owner is None:
            return self._names_type(other, source, qualifier, owner)
        if qualifier[:1].isupper():
            return self._names_type(other, source, qualifier, owner)
        return self._object_of(other, source, qualifier, owner)

    def _argument(
        self, other: Source, source: Source, open_paren: int, function: Function, index: int, depth: int
    ) -> Found:
        args = other.args(open_paren)
        few = source.language.label in ("Kotlin", "JavaScript")  # parameters may be left out there
        if len(args) > len(function.params) or not few and len(args) != len(function.params):
            return []
        arg = other.argument(args, function, index)
        if arg is None:
            return []
        start = arg.start + len(arg.text) - len(arg.text.lstrip())
        return [
            (
                value,
                (
                    at
                    if isinstance(at, Place)
                    else Place(other.name, other.line_of(start if at is None else at))
                ),
            )
            for value, at in other.strings(arg, depth + 1)
        ]

    def passed_objects(
        self, source: Source, function: Function, index: int, depth: int
    ) -> list[tuple[str, Source, int, int | Place | None]]:
        """The object literals that callers pass for a parameter, here and in other files."""
        key = ("objects", source.name, function.start, index)
        if key in self._busy:
            return []
        self._busy.add(key)
        found = []
        try:
            owner = source.type_at(function.start)
            for other in (source, *self._others(source, "call", [function.name])):
                for open_paren in other.calls_to(function.name)[:_MAX_FILES]:
                    if (
                        other.defines(open_paren)
                        or other is not source
                        and not self._calls(
                            other, source, open_paren, function.name, owner, False, source.is_method(function)
                        )
                    ):
                        continue
                    arg = other.argument(other.args(open_paren), function, index)
                    for text, holder, start, at in other.objects(arg, depth + 1) if arg else ():
                        here = arg.start + len(arg.text) - len(arg.text.lstrip()) if arg else 0
                        place = at if at is not None else here
                        found.append((text, holder, start, self._place(place, other, source)))
        finally:
            self._busy.discard(key)
        return found

    def _place(self, at: int | Place, other: Source, asking: Source) -> int | Place:
        return at if isinstance(at, Place) or other is asking else Place(other.name, other.line_of(at))

    # -- results and properties ----------------------------------------------------------------

    def returned(self, asking: Source, chain: list[str], depth: int) -> Found:
        """What `name(...)`, `Owner.name(...)` or `object.name()` gives back."""
        name = chain[-1]
        key = ("returned", asking.name, *chain)
        if depth > 4 or key in self._busy:
            return []
        self._busy.add(key)
        try:
            answers: list[Found] = []
            for other in (asking, *self._others(asking, "define", chain)):
                for function in other.functions_called(name):
                    owner = other.type_at(function.start)
                    if self._answers(asking, other, chain, owner, other.is_method(function)):
                        answers.append(
                            self._moved(self._results(other, function, chain, owner, depth), other, asking)
                        )
                if answers and other is asking:
                    break
            if len(chain) > 1 and not answers and re.match(r"(?:get|is)[A-Z]", name):  # written by Lombok
                field_name = name[3].lower() + name[4:]
                return self.property(asking, [*chain[:-1], field_name], depth, generated=True)
            if len(chain) > 1 and not answers:  # a record has a method for each of its parts
                return self.property(asking, chain, depth)
            return _agree(answers, asking.declared(chain[-2]) if len(chain) > 1 else set())
        finally:
            self._busy.discard(key)

    def _answers(
        self, asking: Source, other: Source, chain: list[str], owner: Type | None, method: bool
    ) -> bool:
        if len(chain) == 1 or chain[-2] in ("this", "self"):
            return self._reaches(asking, other, chain[-1], owner)
        qualifier = chain[-2]
        if asking.language.family == "go" and (qualifier in asking.packages or not method):
            return self._names_type(asking, other, qualifier, owner)
        if len(chain) > 2 and self._names_type(asking, other, chain[-3], owner):  # Method.FAST.getTransform()
            return True
        if qualifier[:1].isupper() or asking.language.family == "js" and owner is None:
            return self._names_type(asking, other, qualifier, owner)
        return self._object_of(asking, other, qualifier, owner)

    def _results(
        self, other: Source, function: Function, chain: list[str], owner: Type | None, depth: int
    ) -> Found:
        found: Found = []
        for result in other.returns(function):
            words = _WORD_RE.findall(result.text)
            if owner is not None and words and re.fullmatch(rf"\s*(?:this\.)?{_IDENT}\s*", result.text):
                held = self._held(other, owner, words[-1], chain, depth)
                if held is not None:
                    found += held
                    continue
            found += other.strings(result, depth + 1)
        return found if len({value for value, _ in found}) <= _MAX_RESULTS else []

    def _held(self, source: Source, owner: Type, name: str, chain: list[str], depth: int) -> Found | None:
        """What the field of an enum holds, for each of its constants or for the one that is named."""
        if owner.kind != "enum":
            return None
        parameter = source.constructor_parameter(owner, name)
        if parameter is None:
            return None
        function, index = parameter
        constants = enum_constants(source, owner)
        wanted = [c for c in constants if len(chain) > 1 and c[0] == chain[-2]]
        if not wanted and len(constants) > _MAX_CONSTANTS:
            return []
        found: Found = []
        for _, open_paren in wanted or constants:
            arg = source.argument(source.args(open_paren), function, index)
            if arg is not None:
                start = arg.start + len(arg.text) - len(arg.text.lstrip())
                found += [
                    (value, None if wanted else start if at is None else at)
                    for value, at in source.strings(arg, depth + 1)
                ]
        return found

    def property(self, asking: Source, chain: list[str], depth: int, generated: bool = False) -> Found:
        """What `object.name` holds, where the constructor of its class sets it."""
        name, qualifier = chain[-1], chain[-2]
        key = ("property", asking.name, *chain)
        if depth > 4 or key in self._busy or qualifier in ("this", "self", "super"):
            return []
        self._busy.add(key)
        try:
            answers: list[Found] = []
            for other in (asking, *self._others(asking, "property", chain)):
                for owner in other.types():
                    named = len(chain) > 2 and self._names_type(asking, other, chain[-3], owner)
                    if not named and not self._object_of(asking, other, qualifier, owner):
                        continue
                    if generated and not other.writes_getters(owner):
                        continue
                    parameter = other.constructor_parameter(owner, name)
                    if parameter is None:
                        continue
                    found = self._held(other, owner, name, chain, depth)
                    if found is None:
                        function, index = parameter
                        default = function.params[index][1]
                        found = [
                            *other.from_callers(function, index, depth + 1),
                            *([(default, None)] if default else []),
                        ]
                    answers.append(self._moved(found, other, asking))
            return _agree(answers, asking.declared(qualifier))
        finally:
            self._busy.discard(key)

    def _moved(self, found: Found, source: Source, asking: Source) -> Found:
        """Positions in one file, as places that another file can report."""
        if source is asking:
            return found
        return [
            (value, Place(source.name, source.line_of(at)) if isinstance(at, int) else at)
            for value, at in found
        ]


# How a name looks where it is called, defined, set, extended, or part of a constructor: what
# stands in front of it, and what follows.
_USED_AS: dict[str, tuple[tuple[re.Pattern[str], re.Pattern[str]], ...]] = {
    kind: tuple((re.compile(before + r"\Z"), re.compile(after)) for before, after in looks)
    for kind, looks in {
        "call": [("", r"\s*(?:<[^<>()]{0,80}>\s*)?\(")],
        "define": [
            (r"[\w>\]?)]\s+", r"\s*(?:\[[^\]]{0,80}\]\s*|<[^<>()]{0,80}>\s*)?\("),
            (r"(?:^|[^.])", r"\s*=\s*(?:async\s*)?\(?[^()=;]{0,300}\)?\s*(?::[^=\n]{1,60})?=>"),
            (r"(?:^|[^.])", r"\s*\([^(){};]{0,500}\)\s*(?::[^{};\n]{1,80})?\{"),
        ],
        "set": [("", r"[^=;(){}\n]{0,100}=(?!=)|[\"']?\s*:")],
        "extends": [(r"(?:extends|implements|:)[^{};=]{0,200}", "")],
        "property": [(r"\b(?:val|var)\s+", r"\s*:"), (r"\w[>\]]?\s+", r"\s*[,);]")],
    }.items()
}


def _is_used_as(kind: str, name: str, text: str) -> bool:
    at = text.find(name)
    for _ in range(1000):
        if at < 0:
            return False
        end = at + len(name)
        if not (text[at - 1 : at].isalnum() or text[at - 1 : at] in ("_", "$")) and not (
            text[end : end + 1].isalnum() or text[end : end + 1] in ("_", "$")
        ):
            before = text[max(0, at - 220) : at]
            if any(front.search(before) and after.match(text, end) for front, after in _USED_AS[kind]):
                return True
        at = text.find(name, end)
    return False


_SCRIPTS = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".mts", ".cts")


def _module(path: str) -> str:
    """The name JavaScript imports a file by: without its ending, and a folder for its index."""
    return re.sub(r"(?:\.d)?\.[cm]?[jt]sx?$", "", path).removesuffix("/index")


def _ends_with(path: str, folder: str) -> bool:
    """Compare the last two parts, or the only one: `example.com/app/internal/sums` is `internal/sums`."""
    tail = "/".join(folder.split("/")[-2:])
    return path == tail or path.endswith(f"/{tail}")


def _agree(answers: Iterable[Found], declared: set[str]) -> Found:
    """Of several methods with one name, none is known to be meant unless the type of the object is."""
    given = [answer for answer in answers if answer]
    if len(given) > 1 and not declared:
        return []
    found = [one for answer in given for one in answer]
    return found if len({value for value, _ in found}) <= _MAX_CONSTANTS else []


def _qualifier(before: str) -> tuple[str, bool]:
    """The word before `.name(`, and whether there was a dot at all."""
    match = re.search(rf"(?:({_IDENT})|[)\]\"'`])\s*(?:!!|\?)?(?:\.|::)\s*$", before)
    return (match[1] or "", True) if match else ("", False)


def follow_names(project: Project) -> dict[str, list[tuple[Place, Hit, str]]]:
    """Search for the open names, look again at the files that asked, and so on while it opens more.

    Returns everything found in those files, by file: where it is, what it is, and what was called.
    """
    from .apiscan import scan_api_calls

    found: dict[str, list[tuple[Place, Hit, str]]] = {}
    for _ in range(_ROUNDS):
        if not project.has_open_names():
            break
        project.search()
        for name in list(project.asked):
            entry = project.files[name]
            try:
                source = project.source(name)
                if source is not None:
                    found[name] = [
                        (line if isinstance(line, Place) else Place(name, line), hit, called)
                        for line, hit, called in scan_api_calls(
                            source.text, entry.language, project.include_tests, source=source
                        )
                    ]
            except RecursionError:
                continue
    return found
