"""Detection rules written as data, so that adding a library takes no Python.

A rule file is JSON. Each rule names one function, class or constant, and says which algorithm it
uses, or which argument holds the algorithm's name:

    {
      "rules": [
        {
          "language": "java",
          "name": "Vault.signRsa",
          "finds": "rsa",
          "examples": ["Vault.signRsa(data)"],
          "not_found": ["other.signRsa(data)"]
        },
        {
          "language": "python",
          "name": "vault.digest",
          "argument": 0,
          "examples": [{"code": "vault.digest('sha1', data)", "finds": "sha-1"}]
        }
      ]
    }

A name can end in `*`, which stands for the rest of a word (`Vault.*` is every member of `Vault`), and `language` can be a list, for a
library that Java and Kotlin share. There are no regular expressions, so
a rule file cannot make a scan slow, and rules from a file only add findings: they never replace
or hide what the built-in rules report.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field, replace
from functools import lru_cache
import json
from pathlib import Path
import re

from .algnames import parse_algorithm
from .apiscan import Hit, scan_api_calls
from .classify import Exposure, classify
from .rules import LANGUAGES, Language, Rule
from .rules.core import DOUBLE, SINGLE, TRIPLE, assigned, fixed, named, tokens


_COMMUNITY = Path(__file__).parent / "rules" / "community"
_MAX_FILE_BYTES = 1024 * 1024
_MAX_RULES = 5000

# Python has its own analyser. This is only what the rules in a file need to read it.
_PYTHON = Language(
    "Python",
    tokens(r"#[^\n]*", rf"{TRIPLE}|'''(?s:.*?)'''|{DOUBLE}|{SINGLE}"),
    (assigned(end=r"\n"),),
)
_BY_NAME: dict[str, tuple[Language, tuple[str, ...]]] = {}
for _extension, _language in {**LANGUAGES, ".py": _PYTHON}.items():
    _known = _BY_NAME.get(_language.label.lower(), (_language, ()))
    _BY_NAME[_language.label.lower()] = (_language, (*_known[1], _extension))
_SHORT_NAMES = {
    "js": "javascript", "typescript": "javascript", "ts": "javascript", "c": "c/c++", "c++": "c/c++", "cpp": "c/c++",
    "csharp": "c#", "scala": "kotlin",
}

_FIELDS = frozenset({"language", "name", "finds", "argument", "called", "note", "examples", "not_found"})
_NAME = re.compile(r"[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*(?:\.?\*)?")


@dataclass(frozen=True)
class FileRule:
    """One rule as a file states it."""

    languages: tuple[str, ...]
    name: str
    finds: tuple[str, ...]
    argument: int | None
    called: bool
    note: str
    examples: tuple[tuple[str, tuple[str, ...]], ...]
    not_found: tuple[str, ...]


@dataclass
class RuleSet:
    """The rules of one or more files, ready to scan with, by file extension."""

    rules: list[FileRule] = field(default_factory=list)
    languages: dict[str, Language] = field(default_factory=dict)
    # A file that holds none of these words cannot match, which is quicker than reading it as code.
    words: dict[str, re.Pattern[str]] = field(default_factory=dict)

    def scan(self, extension: str, text: str, include_tests: bool = False) -> Iterable[tuple[int, Hit, str, str]]:
        """Yield (line, hit, what was called, language) for every use the rules name."""
        language = self.languages.get(extension)
        if language is None or not self.words[extension].search(text):
            return
        for line, hit, called in scan_api_calls(text, language, include_tests):
            if hit.note != "SSH key exchange":  # found by name in any string, and not by a rule here
                yield line, hit, called, language.label


def _language(name: str) -> tuple[Language, tuple[str, ...]] | None:
    low = name.strip().lower()
    return _BY_NAME.get(_SHORT_NAMES.get(low, low))


def _strings(value: object, what: str, where: str) -> tuple[str, ...]:
    values = [value] if isinstance(value, str) else value
    if not isinstance(values, list) or not all(isinstance(v, str) and v.strip() for v in values):
        raise ValueError(f"{where}: `{what}` must be text or a list of texts")
    return tuple(values)


def _algorithms(value: object, where: str) -> tuple[str, ...]:
    found = _strings(value, "finds", where)
    for name in found:
        if classify(name).exposure is Exposure.UNKNOWN:
            raise ValueError(f"{where}: pqaudit does not know the algorithm `{name}`. `pqaudit classify --list` shows them")
    return found


def _read_rule(raw: object, where: str) -> FileRule:
    if not isinstance(raw, dict):
        raise ValueError(f"{where}: a rule must be an object")
    unknown = sorted(set(raw) - _FIELDS)
    if unknown:
        raise ValueError(f"{where}: unknown field `{unknown[0]}`. Known fields: {', '.join(sorted(_FIELDS))}")
    name = raw.get("name")
    languages = _strings(raw.get("language"), "language", where)
    if not languages or any(_language(language) is None for language in languages):
        raise ValueError(f"{where}: `language` must be one of: {', '.join(sorted(_BY_NAME))}")
    if not isinstance(name, str) or not _NAME.fullmatch(name):
        raise ValueError(f"{where}: `name` must be a dotted name such as `Vault.signRsa`, `Vault.sign*` or `Vault.*`")
    argument, called = raw.get("argument"), raw.get("called", True)
    if ("finds" in raw) == (argument is not None):
        raise ValueError(f"{where}: give either `finds` or `argument`")
    if argument is not None and (isinstance(argument, bool) or not isinstance(argument, int) or not 0 <= argument < 50):
        raise ValueError(f"{where}: `argument` is the position of the argument, counted from 0")
    if not isinstance(called, bool) or (argument is not None and not called):
        raise ValueError(f"{where}: `called` must be true or false, and true with `argument`")
    note = raw.get("note", "")
    if not isinstance(note, str) or len(note) > 200:
        raise ValueError(f"{where}: `note` must be a text of at most 200 characters")
    finds = _algorithms(raw["finds"], where) if "finds" in raw else ()

    examples: list[tuple[str, tuple[str, ...]]] = []
    given = raw.get("examples", [])
    if not isinstance(given, list):
        raise ValueError(f"{where}: `examples` must be a list")
    for example in given:
        if isinstance(example, str) and finds:
            examples.append((example, finds))
        elif isinstance(example, dict) and isinstance(example.get("code"), str) and "finds" in example:
            examples.append((example["code"], _algorithms(example["finds"], where)))
        else:
            raise ValueError(f'{where}: an example is code, or {{"code": ..., "finds": ...}} for a rule with `argument`')
    not_found = _strings(raw["not_found"], "not_found", where) if raw.get("not_found") else ()
    return FileRule(languages, name, finds, argument, called, " ".join(note.split()), tuple(examples), not_found)


def _add(language: Language, rule: FileRule) -> None:
    *before, last = rule.name.split(".")
    after = frozenset(before[-1:]) or None
    if rule.argument is None:
        hits = fixed(*rule.finds, note=rule.note)
    else:
        hits = named(rule.argument, parse_algorithm)
    built = Rule(hits, after=after, called=rule.called)
    if last.endswith("*"):
        language.patterns.append((re.compile(re.escape(last[:-1]) + r"[\w$]*"), lambda _: built))
    else:
        language.rules.setdefault(last, []).append(built)


def build_rule_set(rules: Iterable[FileRule]) -> RuleSet:
    """Make rules ready to scan with, apart from the built-in ones."""
    found = RuleSet(list(rules))
    words: dict[str, set[str]] = {}
    for rule in found.rules:
        for name in rule.languages:
            base, extensions = _language(name) or (_PYTHON, ())
            for extension in extensions:
                if extension not in found.languages:
                    # The same way of reading the language, and none of its rules.
                    found.languages[extension] = replace(base, rules={}, patterns=[], relevant=None, _seen={})
                _add(found.languages[extension], rule)
                words.setdefault(extension, set()).add(re.escape(rule.name.rstrip(".*").rsplit(".", 1)[-1]))
    found.words = {extension: re.compile("|".join(sorted(names))) for extension, names in words.items()}
    return found


def read_rule_file(path: str | Path) -> list[FileRule]:
    """Read one rule file.

    Raises:
        ValueError: If the file is not a rule file, with the rule and the field that is wrong.
        OSError: If it cannot be read.
    """
    source = Path(path)
    if source.stat().st_size > _MAX_FILE_BYTES:
        raise ValueError(f"{path}: a rule file may be at most {_MAX_FILE_BYTES // 1024} KiB")
    try:
        data = json.loads(source.read_text(encoding="utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise ValueError(f"{path} is not JSON: {exc}") from exc
    rules = data.get("rules") if isinstance(data, dict) else None
    if not isinstance(rules, list) or not rules:
        raise ValueError(f'{path}: a rule file holds {{"rules": [...]}} with at least one rule')
    if len(rules) > _MAX_RULES:
        raise ValueError(f"{path}: at most {_MAX_RULES} rules in one file")
    return [_read_rule(raw, f"{path}, rule {number}") for number, raw in enumerate(rules, start=1)]


@lru_cache(maxsize=1)
def community_rules() -> RuleSet:
    """The rule files that come with pqaudit, in `pqaudit/rules/community`."""
    return build_rule_set(rule for path in sorted(_COMMUNITY.glob("*.json")) for rule in read_rule_file(path))


def load_rules(paths: Iterable[str | Path]) -> RuleSet | None:
    """Read the rule files a person named, or return None when there are none."""
    rules = [rule for path in paths for rule in read_rule_file(path)]
    return build_rule_set(rules) if rules else None


def check_rule(rule: FileRule) -> list[str]:
    """Run a rule on its own examples, in every language it is for, and return what is wrong."""
    problems: list[str] = []
    if not rule.examples:
        problems.append("has no example, so nothing shows that it works")
    for language in rule.languages:
        ready = build_rule_set([replace(rule, languages=(language,))])
        extension = next(iter(ready.languages))

        def found(code: str) -> set[str]:
            hits = ready.scan(extension, code, include_tests=True)
            return {classify(hit.primitive).primitive for _, hit, _, _ in hits}

        for code, wanted in rule.examples:
            missing = {classify(name).primitive for name in wanted} - found(code)
            if missing:
                problems.append(f"{language}: does not find {', '.join(sorted(missing))} in `{code}`")
        for code in rule.not_found:
            extra = found(code)
            if extra:
                problems.append(f"{language}: finds {', '.join(sorted(extra))} in `{code}`, which it should not")
    return problems
