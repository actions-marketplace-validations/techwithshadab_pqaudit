"""Names that lead from one file to another. The labelled projects are in tests/projects."""

from __future__ import annotations

from pathlib import Path
import shutil
import time

import pytest

from pqaudit.filescan import scan_file_in_project, scan_path
from pqaudit.inventory import SuppressedFinding
from pqaudit.mcpguard import MCPAccess
from pqaudit.verify import FIXED, NOT_FIXED, verify_path
from scripts.measure_detection import PROJECTS, measure_project

HELPER = """package app;
class Hashing {
    static byte[] digest(String name, byte[] data) throws Exception {
        return java.security.MessageDigest.getInstance(name).digest(data);
    }
}
"""
CALLER = """package app;
class Caller {
    void run(byte[] data) throws Exception {
        Hashing.digest("MD5", data);
    }
}
"""


def write(folder: Path, **files: str) -> Path:
    for name, text in files.items():
        path = folder / name.replace("__", "/").replace("_java", ".java").replace("_kt", ".kt").replace(
            "_ts", ".ts"
        ).replace("_go", ".go")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return folder


def found(folder: Path, **options: bool) -> set[tuple[str, str]]:
    return {(item.location, item.finding.primitive) for item in scan_path(folder, **options)}


@pytest.mark.parametrize("name", sorted(p.name for p in PROJECTS.iterdir()))
def test_every_labelled_use_in_a_project_is_reported_and_nothing_else(name: str) -> None:
    score = measure_project(PROJECTS / name)
    assert score.missed == set()
    assert score.false == set()
    assert len(score.found) >= {"go": 5, "java": 14, "kotlin": 12, "typescript": 9}[name]


def test_a_helper_and_its_caller_need_each_other(tmp_path: Path) -> None:
    write(tmp_path, Hashing_java=HELPER, Caller_java=CALLER)
    (item,) = scan_path(tmp_path)
    assert item.location == "Caller.java:4"
    assert item.detail == "Java `MessageDigest.getInstance` (`MD5`), used in Hashing.java"
    assert scan_path(tmp_path / "Caller.java") == ()
    assert scan_path(tmp_path / "Hashing.java") == ()


def test_the_order_of_files_does_not_matter(tmp_path: Path) -> None:
    first = write(tmp_path / "a", Hashing_java=HELPER, Zebra_java=CALLER.replace("Caller", "Zebra"))
    second = write(tmp_path / "b", Hashing_java=HELPER, Ape_java=CALLER.replace("Caller", "Ape"))
    assert found(first) == {("Zebra.java:4", "MD5")}
    assert found(second) == {("Ape.java:4", "MD5")}


def test_callers_in_tests_count_only_when_asked_for(tmp_path: Path) -> None:
    write(tmp_path, src__Hashing_java=HELPER, src__test__Caller_java=CALLER)
    assert found(tmp_path) == set()
    assert found(tmp_path, include_tests=True) == {("src/test/Caller.java:4", "MD5")}


def test_an_ignore_comment_counts_where_the_finding_is(tmp_path: Path) -> None:
    write(
        tmp_path,
        Hashing_java=HELPER,
        Caller_java=CALLER.replace("data);", "data); // pqaudit: ignore old format"),
    )
    suppressed: list[SuppressedFinding] = []
    assert scan_path(tmp_path, suppressed_out=suppressed) == ()
    assert [(s.location, s.primitive) for s in suppressed] == [("Caller.java:4", "md5")]


def test_what_was_half_known_is_replaced(tmp_path: Path) -> None:
    """On its own the helper is an HMAC with some hash. The caller says which."""
    write(
        tmp_path,
        mac_ts="import { createHmac } from 'crypto';\nexport function mac(alg: string, key: string) {\n  return createHmac(alg, key);\n}\n",
        use_ts="import { mac } from './mac';\nmac('md5', 'key');\n",
    )
    assert found(tmp_path) == {("use.ts:2", "HMAC-MD5")}
    (tmp_path / "use.ts").unlink()
    assert found(tmp_path) == {("mac.ts:3", "HMAC")}


def test_two_classes_with_one_name_are_told_apart(tmp_path: Path) -> None:
    constants = 'package {0};\npublic class Names {{ public static final String HASH = "{1}"; }}\n'
    user = "package app;\nimport {0}.Names;\nclass Use {{ void f() throws Exception {{ java.security.MessageDigest.getInstance(Names.HASH); }} }}\n"
    write(
        tmp_path,
        one__Names_java=constants.format("one", "MD5"),
        two__Names_java=constants.format("two", "SHA-1"),
        app__Use_java=user.format("two"),
    )
    assert found(tmp_path) == {("app/Use.java:3", "SHA-1")}


def test_a_method_with_many_results_is_a_table(tmp_path: Path) -> None:
    names = ["MD5", "SHA-1", "SHA-224", "SHA-256", "SHA-384", "SHA-512", "SHA3-256"]
    cases = "".join(f'            case {n}: return "{name}";\n' for n, name in enumerate(names))
    write(
        tmp_path,
        Table_java="package app;\nclass Table {\n    static String of(int n) {\n        switch (n) {\n"
        + cases
        + "        }\n    }\n}\n",
        Use_java="package app;\nclass Use {\n    void f(int n) throws Exception { java.security.MessageDigest.getInstance(Table.of(n)); }\n}\n",
    )
    assert found(tmp_path) == set()


def test_names_that_go_round_in_circles_end(tmp_path: Path) -> None:
    write(
        tmp_path,
        A_java="package a;\nclass A { static final String X = B.Y; static String f() { return B.f(); } }\n",
        B_java="package a;\nclass B { static final String Y = A.X; static String f() { return A.f(); } }\n",
        Use_java="package a;\nclass Use { void f(String s) throws Exception { java.security.MessageDigest.getInstance(A.X);"
        " java.security.MessageDigest.getInstance(A.f()); f(s); java.security.MessageDigest.getInstance(s); } }\n",
    )
    assert found(tmp_path) == set()


def test_verify_looks_at_the_project_around_a_file(tmp_path: Path) -> None:
    """Alone, the caller has no finding, and a check would call it fixed while MD5 is still there."""
    write(tmp_path, pom_xml="", src__app__Hashing_java=HELPER, src__app__Caller_java=CALLER)
    (tmp_path / "pom_xml").rename(tmp_path / "pom.xml")
    caller = tmp_path / "src" / "app" / "Caller.java"
    before = {"remediation_plan": [
        {"priority": "P0", "discovery": {"location": "src/app/Caller.java:4", "source": "code",
         "detail": "Java `MessageDigest.getInstance` (`MD5`), used in src/app/Hashing.java", "finding": {"primitive": "MD5"}}}
    ]}  # fmt: skip
    assert verify_path(caller, before=before).status == NOT_FIXED
    caller.write_text(CALLER.replace("MD5", "SHA-512"), encoding="utf-8")
    assert verify_path(caller, before=before).status == FIXED


def test_nothing_outside_the_allowed_folder_is_read(tmp_path: Path) -> None:
    write(
        tmp_path, src__app__Caller_java=CALLER, src__lib__Hashing_java=HELPER.replace("class", "public class")
    )
    (tmp_path / ".git").mkdir()
    caller = tmp_path / "src" / "app" / "Caller.java"
    assert [i.location for i in scan_file_in_project(caller)] == ["Caller.java:4"]
    access = MCPAccess(roots=(tmp_path / "src" / "app",))
    assert scan_file_in_project(caller, within=access.root_of(str(caller))) == ()


@pytest.mark.parametrize(
    "line",
    [
        "java.security.MessageDigest.getInstance(a.b.c.d.e.f.g);",
        "f(f(f(f(f(f(f(x)))))));",
        'g("a" + b + "c" + d + "e" + f);',
        "enum E { A(1), B(2); E(int x) {} }",
        "class K { String s = L.s; }",
        "enum X { A(",
    ],
)
def test_long_files_stay_quick(tmp_path: Path, line: str) -> None:
    body = "package a;\nclass T {\n" + (line + "\n") * 8000 + "}\n"
    write(tmp_path, T_java=body, U_java=body.replace("class T", "class U"), Hashing_java=HELPER)
    start = time.perf_counter()
    scan_path(tmp_path)
    assert time.perf_counter() - start < 12


def test_a_project_can_be_moved(tmp_path: Path) -> None:
    shutil.copytree(PROJECTS / "java", tmp_path / "deep" / "java")
    here = {(loc.removeprefix("deep/java/"), p) for loc, p in found(tmp_path)}
    assert here == found(PROJECTS / "java")
