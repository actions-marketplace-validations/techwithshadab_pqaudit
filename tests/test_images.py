"""Container images: what is left after all layers is what counts."""

from __future__ import annotations

import gzip
import io
import json
from pathlib import Path
import sys
import tarfile
import time
import warnings

import pytest

from pqaudit.filescan import scan_path
from pqaudit.inventory import DiscoveryItem

ELF = b"\x7fELF\x02\x01\x01" + bytes(57)
OLD = ELF + b'\0OpenSSL 3.0.13 30 Jan 2024\0OPENSSLDIR: "/usr/lib/ssl"\0'
NEW = ELF + b'\0OpenSSL 3.5.6 7 Apr 2026\0OPENSSLDIR: "/usr/lib/ssl"\0'
KEY = b"-----BEGIN RSA PRIVATE KEY-----\nMIIBOgIBAAJBAKj34GkxFhD90vcNLYLInFEX6Ppy1tPf9Cnzj4p4WGeKLs1Pt8Qu\n-----END RSA PRIVATE KEY-----\n"
LIB = "usr/lib/x86_64-linux-gnu/libcrypto.so.3"


def layer(files: dict[str, bytes | str]) -> bytes:
    """Pack one layer. A text value is a hard link when it starts with `=`, or else a symbolic link."""
    packed = io.BytesIO()
    with tarfile.open(fileobj=packed, mode="w") as tar:
        for name, content in files.items():
            info = tarfile.TarInfo(name)
            if isinstance(content, str):
                info.type = tarfile.LNKTYPE if content.startswith("=") else tarfile.SYMTYPE
                info.linkname = content.lstrip("=")
                tar.addfile(info)
            else:
                info.size = len(content)
                tar.addfile(info, io.BytesIO(content))
    return packed.getvalue()


def add(tar: tarfile.TarFile, name: str, content: bytes) -> None:
    info = tarfile.TarInfo(name)
    info.size = len(content)
    tar.addfile(info, io.BytesIO(content))


def saved(path: Path, *images: tuple[str, list[bytes]], blobs: bool = True) -> Path:
    """Write what `docker save` writes: today's layout, or the one from before Docker 25."""
    with tarfile.open(path, "w") as tar:
        listed = []
        for number, (name, layers) in enumerate(images):
            names = [
                f"blobs/sha256/{number}{at}" if blobs else f"{number}{at}/layer.tar"
                for at in range(len(layers))
            ]
            for at, content in zip(names, layers):
                add(tar, at, content)
            listed.append({"Config": "config.json", "RepoTags": [name], "Layers": names})
        add(tar, "manifest.json", json.dumps(listed).encode())
    return path


def oci(files: list[bytes], nested: bool = False) -> dict[str, bytes]:
    """The files of an OCI layout, with the image straight in the index or one index further."""
    blobs = {f"blobs/sha256/{at}aa": content for at, content in enumerate(files)}
    image = {"layers": [{"digest": f"sha256:{at}aa"} for at in range(len(files))]}
    blobs["blobs/sha256/image"] = json.dumps(image).encode()
    entry: dict[str, object] = {"digest": "sha256:image", "platform": {"os": "linux"}}
    if nested:
        proof = {"digest": "sha256:proof", "platform": {"os": "unknown", "architecture": "unknown"}}
        blobs["blobs/sha256/proof"] = json.dumps({"layers": [{"digest": "sha256:missing"}]}).encode()
        blobs["blobs/sha256/list"] = json.dumps({"manifests": [entry, proof]}).encode()
        entry = {"digest": "sha256:list"}
    return {
        "oci-layout": b'{"imageLayoutVersion": "1.0.0"}',
        "index.json": json.dumps({"manifests": [entry]}).encode(),
        **blobs,
    }


def told(items: tuple[DiscoveryItem, ...]) -> list[tuple[str, str]]:
    return sorted(
        (item.location.partition("!/")[2], item.detail.partition(" has ")[0].partition(" offers ")[0])
        for item in items
    )


@pytest.mark.parametrize("blobs", [True, False], ids=["today", "before Docker 25"])
def test_a_later_layer_replaces_an_earlier_one(tmp_path: Path, blobs: bool) -> None:
    image = saved(tmp_path / "app.tar", ("app:1", [layer({LIB: OLD}), layer({LIB: NEW})]), blobs=blobs)
    assert told(scan_path(image)) == [(LIB, "OpenSSL 3.5.6")]


def test_deleted_files_are_gone(tmp_path: Path) -> None:
    base = layer(
        {LIB: OLD, "app/tls/server.key": KEY, "etc/old/a.key": KEY, "etc/old/b.key": KEY, "opt/x/lib.so": OLD}
    )
    top = layer({
        "app/tls/.wh.server.key": b"", "etc/old/.wh..wh..opq": b"", "etc/old/c.key": KEY, "opt/.wh.x": b"",
        f"{LIB.rpartition('/')[0]}/.wh.libcrypto.so.3": b"",
    })  # fmt: skip
    (item,) = scan_path(saved(tmp_path / "app.tar", ("app:1", [base, top])))
    assert item.location == "app.tar!/etc/old/c.key"
    before = scan_path(saved(tmp_path / "base.tar", ("app:1", [base])))
    assert len(before) == 4


def test_a_file_that_became_a_link_is_gone_and_a_hard_link_counts(tmp_path: Path) -> None:
    image = saved(
        tmp_path / "app.tar", ("app:1", [layer({LIB: OLD, "usr/lib/new.so": NEW}), layer({LIB: "new.so"})])
    )
    assert told(scan_path(image)) == [("usr/lib/new.so", "OpenSSL 3.5.6")]
    image = saved(
        tmp_path / "hard.tar",
        (
            "app:1",
            [
                layer({LIB: OLD, "a/lib.so": f"={LIB}"}),
                layer({f"{LIB.rpartition('/')[0]}/.wh.libcrypto.so.3": b""}),
            ],
        ),
    )
    assert told(scan_path(image)) == [("a/lib.so", "OpenSSL 3.0.13")]


def test_one_version_is_told_once_per_image(tmp_path: Path) -> None:
    image = saved(
        tmp_path / "app.tar", ("app:1", [layer({LIB: OLD, "app/a": OLD, "app/b": OLD, "app/c": NEW})])
    )
    items = scan_path(image)
    assert told(items) == [("app/c", "OpenSSL 3.5.6"), (LIB, "OpenSSL 3.0.13")]
    assert any("also in 2 more files" in item.detail for item in items)


def test_each_image_in_an_archive_is_named(tmp_path: Path) -> None:
    image = saved(
        tmp_path / "two.tar",
        ("app:1", [layer({LIB: OLD})]),
        ("app:2", [layer({LIB: NEW, "app/server.key": KEY})]),
    )
    assert {item.location for item in scan_path(image)} == {
        f"two.tar [app:1]!/{LIB}",
        f"two.tar [app:2]!/{LIB}",
        "two.tar [app:2]!/app/server.key",
    }


@pytest.mark.parametrize("nested", [False, True], ids=["one image", "index with build records"])
def test_oci_layout_as_a_file_and_as_a_folder(tmp_path: Path, nested: bool) -> None:
    files = oci([gzip.compress(layer({LIB: OLD, "app/x": OLD})), layer({LIB: NEW, "app/.wh.x": b""})], nested)
    folder = tmp_path / "image"
    with tarfile.open(tmp_path / "image.tar", "w") as tar:
        for name, content in files.items():
            add(tar, name, content)
            (folder / name).parent.mkdir(parents=True, exist_ok=True)
            (folder / name).write_bytes(content)
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        assert told(scan_path(tmp_path / "image.tar")) == [(LIB, "OpenSSL 3.5.6")]
        assert told(scan_path(folder)) == [(LIB, "OpenSSL 3.5.6")]


def test_an_image_folder_cannot_point_outside_itself(tmp_path: Path) -> None:
    (tmp_path / "secret").mkdir()
    files = oci([layer({LIB: OLD})])
    (tmp_path / "secret" / "0aa").write_bytes(files.pop("blobs/sha256/0aa"))
    (tmp_path / "secret" / "image").write_bytes(files.pop("blobs/sha256/image"))
    folder = tmp_path / "image"
    (folder / "blobs").mkdir(parents=True)
    for name, content in files.items():
        (folder / name).write_bytes(content)
    (folder / "blobs" / "sha256").symlink_to(tmp_path / "secret")
    assert scan_path(folder) == ()


def test_settings_certificates_and_java_in_an_image(tmp_path: Path) -> None:
    image = saved(
        tmp_path / "app.tar",
        (
            "app:1",
            [
                layer({
                    "etc/nginx/nginx.conf": b"server { ssl_protocols TLSv1.2 TLSv1.3; ssl_ecdh_curve X25519:prime256v1; }",
                    "usr/lib/jvm/java-21/release": b'IMPLEMENTOR="Eclipse Adoptium"\nJAVA_VERSION="21.0.5"\n',
                    "etc/os-release-info/release": b"nothing about Java",
                    "app/lib/bcprov-jdk18on-1.78.1.jar": b"PK\x03\x04",
                    "app/lib/bc-fips-2.0.0.jar": b"PK\x03\x04",
                    "etc/pki/tls/private/server.key": KEY,
                    "etc/ssl/certs/ca-certificates.crt": KEY,
                    "usr/share/ca-certificates/mozilla/Root.crt": KEY,
                })
            ],
        ),
    )  # fmt: skip
    items = scan_path(image)
    places = {item.location.partition("!/")[2] for item in items}
    assert places == {
        "etc/nginx/nginx.conf",
        "usr/lib/jvm/java-21/release",
        "app/lib/bcprov-jdk18on-1.78.1.jar",
        "etc/pki/tls/private/server.key",
    }
    details = " ".join(item.detail for item in items)
    assert "Java 21.0.5 has no X25519MLKEM768" in details
    assert "Bouncy Castle 1.78.1" in details


def test_layers_that_cannot_be_read_are_said_so(tmp_path: Path) -> None:
    packed = b"\x28\xb5\x2f\xfd" + bytes(200)
    image = saved(tmp_path / "app.tar", ("app:1", [layer({LIB: OLD}), packed, b"not a layer" * 100]))
    with pytest.warns(RuntimeWarning, match="2 of 3 layers in app.tar could not be read"):
        assert told(scan_path(image)) == [(LIB, "OpenSSL 3.0.13")]


@pytest.mark.skipif(sys.version_info < (3, 14), reason="zstd came with Python 3.14")
def test_zstd_layers(tmp_path: Path) -> None:
    from compression import zstd  # type: ignore[import-not-found,unused-ignore]

    image = saved(tmp_path / "app.tar", ("app:1", [layer({LIB: OLD}), zstd.compress(layer({LIB: NEW}))]))
    assert told(scan_path(image)) == [(LIB, "OpenSSL 3.5.6")]


def test_an_image_that_unpacks_without_end_is_stopped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("pqaudit.images._MAX_IMAGE_BYTES", 1_000_000)
    image = saved(
        tmp_path / "app.tar",
        (
            "app:1",
            [layer({LIB: OLD}), gzip.compress(layer({"zeros": bytes(5_000_000)})), layer({"app/new": NEW})],
        ),
    )
    with pytest.warns(RuntimeWarning, match="more than pqaudit unpacks"):
        assert told(scan_path(image)) == [(LIB, "OpenSSL 3.0.13")]


def test_an_index_that_lists_itself_is_read_once(tmp_path: Path) -> None:
    """Reading it again for every entry took more memory than a computer has."""
    listed = json.dumps({"manifests": [{"digest": "sha256:aa"}, {"digest": "sha256:image"}] * 4_000}).encode()
    folder = tmp_path / "image"
    for name, content in {**oci([layer({LIB: OLD})]), "index.json": listed, "blobs/sha256/aa": listed}.items():
        (folder / name).parent.mkdir(parents=True, exist_ok=True)
        (folder / name).write_bytes(content)
    started = time.perf_counter()
    found = told(scan_path(folder))
    assert time.perf_counter() - started < 4 and len(found) == 1


def test_layers_past_the_limit_are_said_so(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("pqaudit.images._MAX_LAYERS", 2)
    image = saved(tmp_path / "app.tar", ("app:1", [layer({f"etc/{i}": b"x"}) for i in range(3)]))
    with pytest.warns(RuntimeWarning, match="has 3 layers, and only the first 2 were read"):
        scan_path(image)


def test_one_layer_listed_many_times(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """In a row it counts once. Between others it costs what it takes to read, however little it holds."""
    monkeypatch.setattr("pqaudit.images._MAX_IMAGE_BYTES", 100_000_000)
    empty, other = layer({f"etc/{i}": b"" for i in range(1_000)}), layer({LIB: OLD})
    path = tmp_path / "image.tar"
    for names, warned in ((["a"] * 500 + ["b"], False), (["b"] + ["a", "c"] * 200, True)):
        with tarfile.open(path, "w") as tar:
            for name, content in (("a", empty), ("b", other), ("c", empty)):
                add(tar, name, content)
            add(tar, "manifest.json", json.dumps([{"Layers": names}]).encode())
        started = time.perf_counter()
        with warnings.catch_warnings(record=True) as said:
            warnings.simplefilter("always")
            found = told(scan_path(path))
        assert time.perf_counter() - started < 4 and len(found) == 1
        assert any("more than pqaudit unpacks" in str(w.message) for w in said) == warned


@pytest.mark.parametrize(
    "listed",
    [b"[]", b"{}", b"[1, null]", b'[{"Layers": 5}]', b'[{"Layers": ["../../etc/passwd", ""]}]', b"\xff\xfe"],
)
def test_a_broken_manifest_does_not_stop_a_scan(tmp_path: Path, listed: bytes) -> None:
    with tarfile.open(tmp_path / "app.tar", "w") as tar:
        add(tar, "manifest.json", listed)
        add(tar, "index.json", b'{"manifests": [null, 5, {"digest": 7}, {"digest": "sha256:../../x"}]}')
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        assert scan_path(tmp_path / "app.tar") == ()


def test_programs_in_plain_archives(tmp_path: Path) -> None:
    (tmp_path / "release.tar").write_bytes(layer({"app/libcrypto.so.3": OLD, "app/readme": b"hello"}))
    assert told(scan_path(tmp_path / "release.tar")) == [("app/libcrypto.so.3", "OpenSSL 3.0.13")]
