"""pqaudit reads files from strangers' pull requests, so no file may stall or stop a scan."""

from __future__ import annotations

import io
import json
from pathlib import Path
import time
import warnings

import pytest

from pqaudit import filescan, scan_path, scan_source_text
from pqaudit.filescan import pem_blocks
from pqaudit.mcp import serve_mcp_stdio
from pqaudit.remediate import generate_remediation_patches

BUDGET_SECONDS = 6.0  # each of these took from ten seconds to several minutes, or grew without limit

AGENT = "agent model.safetensors pinecone\n"
HOSTILE = {
    "nginx-blank-lines": ("nginx.conf", "\n" * 40_000),
    "nginx-no-semicolons": ("nginx.conf", "ssl_ciphers \n" * 20_000),
    "apache-blank-lines": ("httpd.conf", "\n" * 120_000),
    "caddy-blank-lines": ("Caddyfile", "\n" * 120_000),
    "haproxy-blank-lines": ("haproxy.cfg", "\n" * 120_000),
    "postgresql-blank-lines": ("postgresql.conf", "\n" * 120_000),
    "openssl-blank-lines": ("openssl.cnf", "\n" * 120_000),
    "openssl-spaces": ("openssl.cnf", "Groups" + " " * 200_000),
    "openssl-groups": ("openssl.cnf", "Groups = " + "X25519MLKEM768:DEFAULT:" * 20_000),
    "go-set": (
        "a.go",
        'package a\nimport "crypto"\nvar x = map[crypto.Hash]struct{}{' + "crypto.MD5: {},\n" * 20_000,
    ),
    "go-refused": ("a.go", 'package a\nimport "crypto"\nvar x = ' + "unsupported = {crypto.MD5,\n" * 15_000),
    "yaml-blank-lines": ("stack.yaml", "\n" * 120_000),
    "cargo-toml-blank-lines": ("Cargo.toml", "\n" * 120_000),
    "gemfile-blank-lines": ("Gemfile", "\n" * 120_000),
    "poetry-lock-blank-lines": ("poetry.lock", "\n" * 200_000),
    "pyproject-open-tables": ("pyproject.toml", "[\n" * 40_000),
    "pyproject-open-arrays": ("pyproject.toml", "[project]\n" + "dependencies = [\n" * 12_000),
    "terraform-unclosed-resources": ("main.tf", 'resource "aws_kms_key" "a" {\n' * 12_000),
    "pem-without-end": ("key.pem", "-----BEGIN CERTIFICATE-----\n" * 12_000),
    "pkcs8-without-end": ("id_rsa.pem", "-----BEGIN PRIVATE KEY-----\n" * 12_000),
    "dockerfile-one-long-line": ("Dockerfile", "RUN " + "openssl req " * 40_000),
    "python-one-long-line": ("a.py", "jwt.encode(" * 45_000),
    "go-one-long-string": ("a.go", '"' + "secp256k1" * 60_000),
    "ai-one-long-name": ("a.ts", AGENT + "alg" * 40_000),
    "minified-javascript": ("a.js", "a = 'b'," * 60_000),
    "ai-many-tokens": ("a.js", AGENT + "x = RS256\n" * 30_000),
}


@pytest.mark.parametrize("name", HOSTILE)
def test_time_grows_with_the_file_and_not_with_its_square(name, tmp_path):
    file_name, text = HOSTILE[name]
    (tmp_path / file_name).write_text(text, encoding="utf-8")
    started = time.perf_counter()
    scan_path(tmp_path)
    generate_remediation_patches(tmp_path)
    assert time.perf_counter() - started < BUDGET_SECONDS


CODE = {
    "a.java": "class A { byte[] f(String x) { return MessageDigest.getInstance(x); } }",
    "a.kt": "fun f(x: String) { MessageDigest.getInstance(x) }",
    "a.go": 'package a\n\nimport "crypto/md5"\n\nfunc f() { md5.New() }',
    "a.c": "void f(void) { EVP_md5(); }",
    "a.ts": "function f(x: string) { return crypto.createHash(x); }",
    "a.rs": "use md5::Md5;\nfn f() { Md5::new(); }",
    "a.cs": "using X;\nclass A { void F() { MD5.Create(); } }",
    "a.php": "<?php function f($x) { return hash($x, 1); }",
    "a.rb": "def f(x)\n  Digest::MD5.hexdigest(x)\nend",
    "a.swift": "func f() { Insecure.MD5.hash(data: d) }",
    "a.sol": "contract A { function f() public { sha256(x); } }",
    "a.py": "import hashlib\n\nhashlib.md5()",
}
PADDING = {
    "comments": lambda comment: comment * 20_000,
    "blank-lines": lambda comment: "\n" * 100_000,
    "spaces": lambda comment: "import a " + " " * 100_000 + "x = " + " " * 100_000,
    "calls": lambda comment: "f(" * 20_000,
    "assignments": lambda comment: "x = " * 20_000,
    "braces": lambda comment: "#[cfg(test)] mod a {" * 5_000,
    "one-long-line": lambda comment: "x.sign(y);" * 10_000,
}


@pytest.mark.parametrize("padding", PADDING)
@pytest.mark.parametrize("name", CODE)
def test_source_code_with_long_runs_of_the_same_thing(name, padding):
    comment = "# x\n" if name.endswith((".rb", ".py")) else "// x\n"
    text = f"{CODE[name]}\n{PADDING[padding](comment)}\n{CODE[name]}\n"
    started = time.perf_counter()
    scan_source_text(Path(name), text, name)
    assert time.perf_counter() - started < BUDGET_SECONDS


@pytest.mark.parametrize(
    "source",
    ["x = " + "(" * 90 + "-" * 60_000 + "1" + ")" * 90, "x = " + "a." * 60_000 + "b", "x = 1\0\n"],
    ids=["nested-operators", "nested-attributes", "null-byte"],
)
def test_python_the_parser_gives_up_on_is_read_line_by_line(source, tmp_path):
    (tmp_path / "deep.py").write_text(f"import hashlib\nhashlib.md5(b'')\n{source}\n", encoding="utf-8")
    (tmp_path / "other.py").write_text("import hashlib\nhashlib.sha1(b'')\n", encoding="utf-8")
    found = {(item.location, item.finding.primitive) for item in scan_path(tmp_path)}
    assert {("deep.py:2", "MD5"), ("other.py:2", "SHA-1")} <= found


# One thing used many times. Every use used to read the whole constant, chain or file again:
# 200 KB of the first one took over five minutes.
USED_OFTEN = {
    "python-long-constant": ("a.py", "X = f'" + "{a}" * 33_000 + "'\n" + "hashlib.new(X)\n" * 6_600),
    "python-long-choice": (
        "a.py",
        "X = " + " or ".join(["'a'"] * 12_000) + "\n" + "hashlib.new(X)\n" * 6_600,
    ),
    "python-long-names": ("a.py", ("x = " + "a." * 900 + "b\n") * 100),
    "python-one-longer-name": ("a.py", "x = " + "a." * 60_000 + "b\n"),
    "python-call-chains": ("a.py", ("x = a" + ".sign(1)" * 600 + "\n") * 20),
    "python-assigned-again": (
        "a.py",
        "def f():\n" + "  X = 'md5'\n" * 10_000 + "  hashlib.new(X)\n" * 10_000,
    ),
    "python-git-objects": ("a.py", "def f(): x = b'blob '\n" * 9_000 + "hashlib.sha1(b)\n" * 12_000),
    "java-many-wrappers": (
        "a.java",
        "".join(f"void w{i}(String p) {{ MessageDigest.getInstance(p); }}\n" for i in range(6_000)),
    ),
    "java-constants-of-constants": (
        "a.java",
        "static final String X = Y;\nstatic final String Y = X;\n" * 2_000
        + "MessageDigest.getInstance(X);\n" * 6_000,
    ),
    "ruby-functions-without-end": (
        "a.rb",
        "require 'openssl'\n" + "".join(f"def w{i}(p)\n  OpenSSL::Digest.new(p)\n" for i in range(12_000)),
    ),
    "c-many-calls": ("a.c", "MD5();\n" * 30_000),
}


@pytest.mark.parametrize("name", USED_OFTEN)
def test_what_is_used_often_is_read_once(name):
    file_name, text = USED_OFTEN[name]
    if file_name.endswith(".py"):
        text = "import hashlib\n" + text
    started = time.perf_counter()
    scan_source_text(Path(file_name), text, file_name)
    assert time.perf_counter() - started < BUDGET_SECONDS


def test_ruby_wrappers_whose_names_end_in_a_mark():
    text = (
        "require 'openssl'\ndef digest!(alg)\n  OpenSSL::Digest.new(alg)\nend\ndigest!('MD5')\n"
        "def ok?(alg)\n  OpenSSL::Digest.new(alg)\nend\nok?('SHA1')\n"
    )
    found = {(i.location, i.finding.primitive) for i in scan_source_text(Path("a.rb"), text, "a.rb")}
    assert found == {("a.rb:5", "MD5"), ("a.rb:9", "SHA-1")}


def test_the_nearest_function_with_a_git_header_decides():
    text = (
        "import hashlib\n"
        "def outer(x):\n"
        "    head = b'tree 1'\n"
        "    def inner(y):\n"
        "        return hashlib.sha1(y)\n"
        "    def other(y):\n"
        "        return hashlib.sha1(b'commit 1' + y)\n"
        "    return hashlib.sha1(x)\n"
        "hashlib.sha1(z)\n"
    )
    details = {i.location: i.finding for i in scan_source_text(Path("a.py"), text, "a.py")}
    notes = {i.location: i.detail for i in scan_source_text(Path("a.py"), text, "a.py")}
    assert set(details) == {"a.py:5", "a.py:7", "a.py:8", "a.py:9"}
    assert "`tree`" in notes["a.py:5"] and "`tree`" in notes["a.py:8"]
    assert "`commit`" in notes["a.py:7"] and "Git" not in notes["a.py:9"]


def test_one_file_that_breaks_a_scanner_costs_only_itself(tmp_path, monkeypatch):
    for name in ("a.py", "b.py", "c.py"):
        (tmp_path / name).write_text("import hashlib\nhashlib.md5(b'')\n", encoding="utf-8")
    original = filescan.scan_source_text

    def broken(path: Path, *args, **kwargs):
        if path.name == "b.py":
            raise RuntimeError("bug in a scanner")
        return original(path, *args, **kwargs)

    monkeypatch.setattr(filescan, "scan_source_text", broken)
    with pytest.warns(RuntimeWarning, match=r"b\.py could not be scanned completely \(RuntimeError\)"):
        items = scan_path(tmp_path)
    assert {item.location for item in items} == {"a.py:2", "c.py:2"}


def test_terraform_blocks_keep_their_own_settings_and_lines():
    from pqaudit.cloudscan import scan_cloud_text

    text = (
        '# "{" in a comment\n'
        'resource "aws_kms_key" "first" {\n  tags = { a = "b" }\n  customer_master_key_spec = "RSA_2048"\n}\n\n'
        'resource "aws_kms_key" "default" {\n}\nlocals {\n  customer_master_key_spec = "ECC_NIST_P384"\n}\n'
        'resource "aws_kms_key" "second" {\n  customer_master_key_spec = "ECC_NIST_P256"\n}\n'
    )
    items = scan_cloud_text(Path("main.tf"), text, "main.tf")
    assert [(i.finding.primitive, i.location.split(" ")[0]) for i in items] == [
        ("RSA", "main.tf:2"),
        ("AES-256", "main.tf:7"),  # the default, and not what the locals block after it says
        ("ECDSA", "main.tf:12"),
    ]


def test_cert_manager_findings_point_at_the_right_line():
    from pqaudit.cloudscan import scan_cloud_text

    head = "apiVersion: cert-manager.io/v1\nkind: Certificate\nspec:\n  privateKey:\n    algorithm: "
    text = f"kind: Namespace\n---\n{head}RSA\n---\n\n\n{head}ECDSA\n"
    expected = [f"a.yaml:{n}" for n, line in enumerate(text.splitlines(), 1) if "algorithm" in line]
    items = scan_cloud_text(Path("a.yaml"), text, "a.yaml")
    assert [i.location.split(" ")[0] for i in items] == expected


def test_pem_blocks_returns_each_complete_block():
    text = "x\n-----BEGIN A-----\n1\n-----END A-----\n-----BEGIN B-----\n2\n-----END B-----\n-----BEGIN A-----\n3\n-----END A-----\n-----BEGIN A-----\n4"
    assert [b.strip() for b in pem_blocks(text, "A")] == ["1", "3"]


def test_toml_fallback_reads_only_declared_dependencies():
    text = (
        '[project]\nname = "x"\nkeywords = ["rsa"]\ndependencies = [ "cryptography[ssh]>=1", "requests" ]\n\n'
        '[project.optional-dependencies]  # extras\na = ["pynacl"]\nb = [\n  "ecdsa",\n]\n\n'
        '[[tool.other]]\nname = "paramiko"\nuses = ["paramiko"]\n\n'
        '[tool.poetry.dependencies]\npython = "^3.10"\npyjwt = "2"\n'
    )
    assert filescan._fallback_pyproject_deps(text) == ["cryptography", "requests", "pynacl", "ecdsa", "pyjwt"]


def test_json_nested_too_deeply_to_read_is_skipped(tmp_path):
    from pqaudit.aiscan import extract_mcp_remote_hosts
    from pqaudit.sbom import enrich_sbom_file

    for name in ("mcp.json", "package.json", "package-lock.json", "composer.json", "template.json"):
        (tmp_path / name).write_text('{"mcpServers":' + "[" * 100_000, encoding="utf-8")
    (tmp_path / "a.py").write_text("import hashlib\nhashlib.md5(b'')\n", encoding="utf-8")
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        assert [item.location for item in scan_path(tmp_path)] == ["a.py:2"]
    assert extract_mcp_remote_hosts(tmp_path) == ()
    with pytest.raises(ValueError):
        enrich_sbom_file(tmp_path / "package.json")


def test_the_mcp_server_survives_a_message_nested_too_deeply():
    ping = '{"jsonrpc": "2.0", "id": 7, "method": "ping"}'
    replies = io.StringIO()
    serve_mcp_stdio(stdin=io.StringIO("[" * 100_000 + "\n" + ping + "\n"), stdout=replies)
    first, second = (json.loads(line) for line in replies.getvalue().splitlines())
    assert first["error"]["code"] == -32700
    assert second["id"] == 7 and "result" in second
