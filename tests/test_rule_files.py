"""Detection rules written as JSON: they work, they say what is wrong with them, and they only add."""

import json
from pathlib import Path

import pytest

from pqaudit import scan_path
from pqaudit.cli import main
from pqaudit.rulefiles import build_rule_set, check_rule, community_rules, load_rules, read_rule_file


COMMUNITY = Path(__file__).resolve().parent.parent / "pqaudit" / "rules" / "community"


def write(folder: Path, *rules: dict) -> Path:
    path = folder / "rules.json"
    path.write_text(json.dumps({"rules": list(rules)}), encoding="utf-8")
    return path


@pytest.mark.parametrize("path", sorted(COMMUNITY.glob("*.json")), ids=lambda p: p.name)
def test_every_community_rule_holds(path):
    """This is the only test a contributed rule file needs: its own examples."""
    for number, rule in enumerate(read_rule_file(path), start=1):
        assert check_rule(rule) == [], f"{path.name}, rule {number}"


def test_community_rules_ship_and_apply(tmp_path):
    assert community_rules().rules
    (tmp_path / "A.java").write_text(
        "class A { void a() {\n  h = KeysetHandle.generateNew(PredefinedSignatureParameters.RSA_SSA_PKCS1_3072_SHA256_F4);\n}}\n",
        encoding="utf-8",
    )
    assert [(i.location, i.primitive) for i in scan_path(tmp_path)] == [("A.java:2", "rsa")]


CODE = {
    "app.py": 'from acme import vault\nALG = "sha1"\nvault.digest(ALG, b"x")\n# vault.digest("md5")\nprint("vault.sign(x)")\nvault.sign(d)\n',
    "main.go": 'package main\nfunc main() {\n\tvault.Sign(data)\n\t// vault.Sign(data)\n}\n',
    "a.ts": "import { vault } from 'acme';\nvault.sign(data);\nconst x = { sign: 1 };\n",
    "A.kt": 'fun main() { vault.sign(data) }\n',
}
SIGN = {"language": ["python", "ts", "kotlin"], "name": "vault.sign", "finds": "rsa", "note": "in-house signer"}


def test_rules_of_your_own(tmp_path):
    project = tmp_path / "project"
    project.mkdir()
    for name, text in CODE.items():
        (project / name).write_text(text, encoding="utf-8")
    path = write(
        tmp_path, SIGN, {"language": "go", "name": "vault.Sign", "finds": ["rsa", "sha-1"]},
        {"language": "python", "name": "vault.digest", "argument": 0},
    )  # fmt: skip
    found = {(i.location, i.primitive) for i in scan_path(project, rules=load_rules([path]))}
    assert found == {
        ("app.py:3", "sha-1"), ("app.py:6", "rsa"), ("main.go:3", "rsa"), ("main.go:3", "sha-1"), ("a.ts:2", "rsa"),
        ("A.kt:1", "rsa"),
    }  # fmt: skip
    assert scan_path(project) == (), "without the file nothing is found"


def test_a_rule_never_hides_what_the_built_in_rules_find(tmp_path):
    (tmp_path / "A.java").write_text('class A { void a() { MessageDigest.getInstance("MD5"); } }\n', encoding="utf-8")
    rules = load_rules([write(tmp_path, {"language": "java", "name": "MessageDigest.getInstance", "finds": "sha-256"})])
    assert {i.primitive for i in scan_path(tmp_path / "A.java", rules=rules)} == {"md5", "sha-256"}
    (tmp_path / "a.py").write_text("import hashlib\nhashlib.md5(b'x')\n", encoding="utf-8")
    rules = load_rules([write(tmp_path, {"language": "python", "name": "hashlib.md5", "finds": "sha-256"})])
    assert {i.primitive for i in scan_path(tmp_path / "a.py", rules=rules)} == {"md5", "sha-256"}


def test_a_finding_of_a_rule_can_be_suppressed(tmp_path):
    path = tmp_path / "a.ts"
    path.write_text("vault.sign(d); // pqaudit: ignore reason=\"moving\"\n", encoding="utf-8")
    skipped = []
    assert scan_path(path, rules=load_rules([write(tmp_path, SIGN)]), suppressed_out=skipped) == ()
    assert skipped[0].reason == "moving"


def test_stars(tmp_path):
    (tmp_path / "a.ts").write_text("Legacy.open(k);\nLegacy.signRsa(k);\nOther.signRsa(k);\n", encoding="utf-8")

    def lines(name):
        rules = load_rules([write(tmp_path, {"language": "ts", "name": name, "finds": "rc4"})])
        return [i.location for i in scan_path(tmp_path / "a.ts", rules=rules)]

    assert lines("Legacy.*") == ["a.ts:1", "a.ts:2"]
    assert lines("Legacy.sign*") == ["a.ts:2"]
    assert lines("sign*") == ["a.ts:2", "a.ts:3"]


@pytest.mark.parametrize(
    ("change", "says"),
    [
        ({"language": "cobol"}, "`language` must be one of"),
        ({"language": None}, "`language`"),
        ({"language": []}, "`language`"),
        ({"name": "a b"}, "dotted name"),
        ({"name": ".*"}, "dotted name"),
        ({"name": "(a+)+$"}, "dotted name"),
        ({"finds": "rot13"}, "does not know the algorithm `rot13`"),
        ({"finds": 7}, "`finds` must be"),
        ({"argument": 0}, "either `finds` or `argument`"),
        ({"finds": None, "argument": -1}, "either"),
        ({"called": "no"}, "`called`"),
        ({"regex": "x"}, "unknown field `regex`"),
        ({"note": "x" * 300}, "`note`"),
        ({"examples": "x"}, "`examples` must be a list"),
        ({"examples": [{"code": "x"}]}, "an example is code"),
        ({"not_found": [1]}, "`not_found`"),
    ],
)
def test_a_wrong_rule_is_refused_with_its_number_and_field(tmp_path, change, says):
    path = write(tmp_path, SIGN, {**SIGN, **change})
    with pytest.raises(ValueError, match="rule 2") as error:
        read_rule_file(path)
    assert says in str(error.value)


@pytest.mark.parametrize("text", ["", "[]", "{}", '{"rules": []}', '{"rules": [1]}', "[" * 100_000, '{"rules": {"a": 1}}'])
def test_a_file_that_is_no_rule_file(tmp_path, text):
    path = tmp_path / "x.json"
    path.write_text(text, encoding="utf-8")
    with pytest.raises(ValueError):
        read_rule_file(path)


def test_check_rules_command(tmp_path, capsys):
    good = {**SIGN, "examples": ["vault.sign(d)"], "not_found": ["other.sign(d)"]}
    assert main(["check-rules", str(write(tmp_path, good))]) == 0
    assert main(["check-rules", str(write(tmp_path, SIGN))]) == 1, "a rule needs an example"
    assert main(["check-rules", str(write(tmp_path, {**good, "examples": ["vault.seal(d)"]}))]) == 1
    assert main(["check-rules", str(write(tmp_path, {**good, "not_found": ["vault.sign(x)"]}))]) == 1
    assert main(["check-rules", str(tmp_path / "none.json")]) == 2
    out = capsys.readouterr().out
    assert "does not find RSA in `vault.seal(d)`" in out and "which it should not" in out


def test_command_line_and_configuration(tmp_path, monkeypatch, capsys):
    (tmp_path / "a.ts").write_text(CODE["a.ts"], encoding="utf-8")
    write(tmp_path, SIGN)
    monkeypatch.chdir(tmp_path)

    def found(*options):
        assert main(["audit", "--no-env", "--path", "a.ts", "--format", "json", *options]) == 0
        return [e["discovery"]["detail"] for e in json.loads(capsys.readouterr().out)["remediation_plan"]]

    assert found() == []
    assert found("--rules", "rules.json") == ["JavaScript `vault.sign` (in-house signer)"]
    (tmp_path / "pqaudit.toml").write_text('[audit]\nrules = ["rules.json"]\n', encoding="utf-8")
    assert found() == ["JavaScript `vault.sign` (in-house signer)"]
    assert main(["scan", "--path", "a.ts", "--rules", "rules.json"]) == 0
    assert "vault.sign" in capsys.readouterr().out
    assert main(["audit", "--rules", "none.json"]) == 2 and main(["scan", "--rules", "a.ts"]) == 2


def test_an_empty_set_does_nothing():
    assert load_rules([]) is None
    assert list(build_rule_set([]).scan(".py", "vault.sign(x)")) == []
