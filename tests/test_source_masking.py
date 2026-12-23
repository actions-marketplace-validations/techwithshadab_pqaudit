"""Go and TypeScript scanning: comment/string masking and key-size precision."""

from __future__ import annotations

from pathlib import Path

import pytest

from pqaudit.codescan import scan_source_text
from pqaudit.srcmask import comment_style_for, mask_source


def scan(name: str, src: str):
    return scan_source_text(Path(f"/tmp/{name}"), src, name)


def primitives(name: str, src: str) -> set[str]:
    return {i.primitive for i in scan(name, src)}


class TestCommentsAreNotFindings:
    """A primitive named in a comment was reported as real usage."""

    def test_go_block_comment_is_not_an_import(self) -> None:
        src = 'package main\n/*\n  we removed "crypto/md5" last year\n*/\nfunc f() {}\n'
        assert primitives("a.go", src) == set()

    def test_go_line_comment_is_not_a_call(self) -> None:
        src = "package main\n// rsa.GenerateKey(rand.Reader, 512) was here\nfunc f() {}\n"
        assert primitives("b.go", src) == set()

    def test_trailing_comment_is_not_a_call(self) -> None:
        src = 'package main\nfunc f() { x := 1 } // rsa.GenerateKey(rand.Reader, 512)\n'
        assert primitives("c.go", src) == set()

    def test_ts_block_comment_is_not_a_call(self) -> None:
        src = '/* createHash("md5") used to live here */\nexport const x = 1;\n'
        assert primitives("a.ts", src) == set()

    def test_a_real_import_is_still_found(self) -> None:
        src = 'package main\nimport "crypto/md5"\nvar h = md5.New()\n'
        assert "md5" in primitives("d.go", src)
        assert "md5" not in primitives("d.go", src.replace("crypto/md5", "example.org/md5"))

    def test_a_real_call_is_still_found(self) -> None:
        src = 'import {createHash} from "crypto";\nconst h = createHash("md5");\n'
        assert "md5" in primitives("b.ts", src)


class TestDataStringsAreNotFindings:
    """Documentation held in a string was reported as real usage."""

    def test_ts_assigned_string_is_prose(self) -> None:
        src = "const note = 'never call createHash(\"sha1\") here';\n"
        assert primitives("c.ts", src) == set()

    def test_call_arguments_are_not_masked(self) -> None:
        src = 'const h = createHash("sha1");\n'
        assert "sha-1" in primitives("d.ts", src)

    @pytest.mark.parametrize(
        "name,src",
        [
            ("infra.tf", 'ssl_policy = "ELBSecurityPolicy-2016-08"\n'),
            ("conf.yml", 'cipher: "aes-128-cbc"\n'),
        ],
    )
    def test_configuration_values_are_never_masked(self, name: str, src: str) -> None:
        """In a config format the assigned string is the configuration itself."""
        masked = mask_source(src, comment_style_for(name))
        assert masked.strip() == src.strip()


class TestKeySizePrecision:
    """A 1024-bit and a 4096-bit RSA key produced identical findings."""

    def test_go_weak_key_is_marked(self) -> None:
        src = "package main\nimport \"crypto/rsa\"\nfunc f() { k, _ := rsa.GenerateKey(rand.Reader, 1024); _ = k }\n"
        detail = scan("e.go", src)[0].detail
        assert "RSA-1024" in detail
        assert "classically weak < 2048 bits" in detail

    def test_go_strong_key_is_not_marked_weak(self) -> None:
        src = "package main\nimport \"crypto/rsa\"\nfunc f() { k, _ := rsa.GenerateKey(rand.Reader, 4096); _ = k }\n"
        detail = scan("f.go", src)[0].detail
        assert "RSA-4096" in detail
        assert "classically weak" not in detail

    def test_go_multiline_call_is_resolved(self) -> None:
        """The size sits on its own line, which a line-based scan cannot see."""
        src = "package main\nimport \"crypto/rsa\"\nfunc f() {\n\tk, _ := rsa.GenerateKey(\n\t\trand.Reader,\n\t\t1024,\n\t)\n\t_ = k\n}\n"
        assert "classically weak < 2048 bits" in scan("g.go", src)[0].detail

    def test_ts_modulus_length_is_resolved(self) -> None:
        src = 'const k = generateKeyPairSync("rsa", { modulusLength: 1024 });\n'
        assert "RSA-1024" in scan("e.ts", src)[0].detail

    def test_ts_multiline_modulus_length_is_resolved(self) -> None:
        src = 'const k = generateKeyPairSync("rsa", {\n  modulusLength: 4096,\n});\n'
        detail = scan("f.ts", src)[0].detail
        assert "RSA-4096" in detail
        assert "classically weak" not in detail

    def test_weak_key_escalates_priority(self) -> None:
        """The marker is the contract risk.py scores on."""
        from pqaudit.risk import build_remediation_plan

        weak = scan("h.go", "package main\nimport \"crypto/rsa\"\nfunc f() { rsa.GenerateKey(rand.Reader, 1024) }\n")
        strong = scan("i.go", "package main\nimport \"crypto/rsa\"\nfunc f() { rsa.GenerateKey(rand.Reader, 4096) }\n")
        wp = build_remediation_plan(weak)[0].priority.value
        sp = build_remediation_plan(strong)[0].priority.value
        assert wp == "P0", wp
        assert sp != "P0", sp


class TestMaskingPreservesTheRest:
    def test_line_numbers_are_unchanged(self) -> None:
        src = 'package main\n/*\nblock\n*/\nimport "crypto/md5"\nvar h = md5.New()\n'
        assert scan("j.go", src)[0].location.endswith(":6")

    def test_suppression_directives_still_work(self) -> None:
        """The directive lives in a comment, which masking blanks."""
        src = 'package main\nimport "crypto/md5"\nvar h = md5.New() // pqaudit: ignore legacy checksum\n'
        assert primitives("k.go", src) == set()

    def test_go_raw_strings_are_handled(self) -> None:
        src = "package main\nimport \"crypto/md5\"\nconst q = `select 1`\nvar h = md5.New()\n"
        assert "md5" in primitives("l.go", src)

    def test_unterminated_string_does_not_swallow_the_file(self) -> None:
        src = 'package main\nconst broken = "oops\nimport "crypto/md5"\n'
        scan("m.go", src)  # must not hang or raise
