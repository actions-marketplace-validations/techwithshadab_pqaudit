"""Code that turns a name into the constant of that name offers a choice and makes none."""

from __future__ import annotations

from pathlib import Path

import pytest

from pqaudit.filescan import scan_path


def found(tmp_path: Path, name: str, text: str) -> list[tuple[int, str]]:
    (tmp_path / name).write_text(text, encoding="utf-8")
    items = scan_path(tmp_path)
    return sorted((int(i.location.rpartition(":")[2]), i.finding.primitive) for i in items)


GO = 'package a\n\nimport "crypto/tls"\n\n'


def test_go_maps_from_names(tmp_path):
    text = GO + (
        "var Versions = map[string]uint16{\n\t`VersionTLS10`: tls.VersionTLS10,\n\t`VersionTLS12`: tls.VersionTLS12,\n}\n"
        'var Suites = map[string]uint16{\n\t"TLS_RSA_WITH_RC4_128_SHA": tls.TLS_RSA_WITH_RC4_128_SHA,\n}\n'
    )
    assert found(tmp_path, "names.go", text) == []


def test_go_settings_still_count(tmp_path):
    text = GO + (
        "var c = tls.Config{\n\tMinVersion: tls.VersionTLS10,\n\tCipherSuites: []uint16{tls.TLS_RSA_WITH_RC4_128_SHA},\n}\n"
        'var named = map[string]uint16{\n\t"default": tls.VersionTLS10,\n}\n'
    )
    lines = {line for line, _ in found(tmp_path, "server.go", text)}
    assert lines == {6, 7, 10}


@pytest.mark.parametrize(
    "table",
    [
        "static const struct algo algs[] = {\n  OPTION(CALG_MD5),\n  OPTION(CALG_RC4),\n  OPTION(CALG_3DES),\n};\n",
        'static const struct algo algs[] = {\n  { "CALG_MD5", CALG_MD5 },\n  { "CALG_RC4", CALG_RC4 },\n};\n',
        "#define MY_SSLVERSION_MAX_TLSv1_0 (MY_SSLVERSION_TLSv1_0 << 16)\n",
    ],
)
def test_c_tables_of_names(tmp_path, table):
    head = "#include <wincrypt.h>\n#include <curl/curl.h>\n"
    assert found(tmp_path, "names.c", head + table.replace("MY_", "CURL_")) == []


def test_c_choices_still_count(tmp_path):
    text = (
        "#include <wincrypt.h>\n#include <openssl/evp.h>\n\n"
        "void f(HCRYPTPROV p) {\n  CryptCreateHash(p, CALG_MD5, 0, 0, &h);\n  CHECK(EVP_rc4());\n}\n"
    )
    assert [line for line, _ in found(tmp_path, "use.c", text)] == [5, 6]
