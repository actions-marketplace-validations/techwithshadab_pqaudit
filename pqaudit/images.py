"""Read container images: what `docker save` writes, OCI archives and OCI folders.

An image is a stack of layers, and a later layer can replace or delete what an earlier one has.
Only what is left at the end is reported, so an old OpenSSL that a later layer upgraded does not
show up. Nothing is unpacked to disk or run.
"""

from __future__ import annotations

from collections import OrderedDict
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from itertools import groupby
import json
from pathlib import Path
import posixpath
import tarfile
from typing import IO
import warnings
import zlib

from .binaries import FoundLibrary, describe_library, is_binary, read_binary
from .inventory import DiscoveryItem

__all__ = ["is_image_folder", "scan_image_folder", "scan_image_tar"]

_MAX_BINARY_BYTES = 256 * 1024 * 1024
_MAX_TEXT_BYTES = 2 * 1024 * 1024
_MAX_LAYER_FILES = 500_000
_MAX_LAYERS = 500  # Docker itself stops at 127
_MAX_JSON_BYTES = 8 * 1024 * 1024
_ENTRY_COST = 8 * 1024  # an empty file takes as long as this many bytes: two million of them reach the limit
_MAX_DOCUMENTS = 200  # indexes and manifests, one per image and platform
_MAX_IMAGE_BYTES = 16 * 1024 * 1024 * 1024  # unpacked: a layer of a few MB can hold a petabyte of zeros

# The certificates of public authorities that every image trusts are not the image's own. Most
# systems keep them in one of these folders and only link to them from `/etc/ssl/certs`, so a
# certificate that is really stored there is somebody's own.
_TRUST_STORES = (
    "usr/share/ca-certificates/", "etc/pki/ca-trust/", "usr/share/pki/", "var/lib/ca-certificates/", "etc/ca-certificates/extracted/",
    "etc/pki/java/", "etc/ssl/cert.pem", "usr/lib/ssl/cert.pem", "etc/pki/tls/cert.pem",
)  # fmt: skip
_TRUST_FILES = (
    "cacert.pem",
    "ca-bundle.crt",
    "ca-bundle.trust.crt",
    "ca-bundle.pem",
    "ca-certificates.crt",
    "cacerts",
)

MemberScan = Callable[[str, bytes], list[DiscoveryItem]]
ScanFor = Callable[[str], MemberScan]


@dataclass
class _Found:
    libraries: list[FoundLibrary] = field(default_factory=list)
    items: list[DiscoveryItem] = field(default_factory=list)


class _TooLarge(Exception):
    pass


def _clean(name: str) -> str:
    return posixpath.normpath("/" + name).lstrip("/")


def _is_trust_store(path: str) -> bool:
    return path.startswith(_TRUST_STORES) or path.rpartition("/")[2] in _TRUST_FILES


def _add_layer(stream: IO[bytes], files: dict[str, _Found], scan_member: MemberScan, left: list[int]) -> None:
    """Apply one layer to the files found so far."""
    with tarfile.open(fileobj=stream, mode="r|*") as layer:
        fresh: set[str] = set()
        for number, member in enumerate(layer):
            left[0] -= member.size + _ENTRY_COST
            if number >= _MAX_LAYER_FILES or left[0] < 0:
                raise _TooLarge
            path = _clean(member.name)
            folder, _, name = path.rpartition("/")
            if name.startswith(".wh."):
                left[0] -= 100 * len(files)  # each one looks through everything found so far
            if name == ".wh..wh..opq":  # everything older in this folder is gone
                for old in [
                    p for p in files if p.startswith(f"{folder}/" if folder else "") and p not in fresh
                ]:
                    del files[old]
                continue
            if name.startswith(".wh."):
                gone = f"{folder}/{name[4:]}".lstrip("/")
                for old in [p for p in files if p == gone or p.startswith(gone + "/")]:
                    del files[old]
                continue
            files.pop(path, None)
            if member.islnk():
                same = files.get(_clean(member.linkname))
                if same is not None:
                    files[path] = same
                    fresh.add(path)
                continue
            if not member.isfile() or not member.size:
                continue
            content = layer.extractfile(member)
            if content is None:
                continue
            start = content.read(16)
            found = _Found()
            if is_binary(start):
                if member.size > _MAX_BINARY_BYTES:
                    warnings.warn(
                        f"{path} in this image is too large to look into", RuntimeWarning, stacklevel=2
                    )
                    continue
                found.libraries = read_binary(start + content.read())
            elif member.size <= _MAX_TEXT_BYTES and not _is_trust_store(path):
                found.items = scan_member(path, start + content.read())
            else:
                found.items = scan_member(path, b"")
            if found.libraries or found.items:
                files[path] = found
                fresh.add(path)


def _report(files: dict[str, _Found], location: str) -> list[DiscoveryItem]:
    """List every library version once, with the first file it is in, and every other finding."""
    items: list[DiscoveryItem] = []
    libraries: OrderedDict[FoundLibrary, list[str]] = OrderedDict()
    for path in sorted(files):
        for library in dict.fromkeys(files[path].libraries):
            libraries.setdefault(library, []).append(path)
        items += files[path].items
    for library, paths in libraries.items():
        first = min(paths, key=lambda p: ("/lib" not in f"/{p}", p))
        item = describe_library(library, f"{location}!/{first}", also=len(paths) - 1)
        if item is not None:
            items.append(item)
    return items


class _Archive:
    """Blobs of an image, by name, in a tar file or in a folder."""

    def __init__(self, tar: tarfile.TarFile | None = None, folder: Path | None = None) -> None:
        self.tar, self.folder = tar, folder
        self.members = {_clean(m.name): m for m in tar.getmembers()} if tar is not None else {}

    @contextmanager
    def open(self, name: str) -> Iterator[IO[bytes] | None]:
        name = _clean(name)
        if self.tar is not None:
            member = self.members.get(name)
            for _ in range(5):  # `docker save` once wrote layers that repeat as links
                if member is None or not member.issym():
                    break
                member = self.members.get(_clean(posixpath.join(posixpath.dirname(name), member.linkname)))
            stream = self.tar.extractfile(member) if member is not None and member.isfile() else None
        else:
            root = (self.folder or Path()).resolve()
            path = (root / name).resolve()
            stream = path.open("rb") if path.is_file() and path.is_relative_to(root) else None
        try:
            yield stream
        finally:
            if stream is not None:
                stream.close()

    def json(self, name: str) -> object:
        with self.open(name) as stream:
            if stream is None:
                return None
            try:
                return json.loads(stream.read(_MAX_JSON_BYTES))
            except ValueError:
                return None


def _blob(descriptor: object) -> str:
    digest = str(descriptor.get("digest", "")) if isinstance(descriptor, dict) else ""
    kind, _, value = digest.partition(":")
    return f"blobs/{kind}/{value}" if value.isalnum() and kind.isalnum() else ""


def _images(archive: _Archive) -> Iterator[tuple[str, list[str]]]:
    """Yield each image as (name, its layers in order)."""
    listed = archive.json("manifest.json")
    if isinstance(listed, list):
        for number, entry in enumerate(listed[:50]):
            if isinstance(entry, dict) and isinstance(entry.get("Layers"), list):
                tags = entry.get("RepoTags") or []
                yield (str(tags[0]) if tags else f"image {number + 1}"), [
                    str(layer) for layer in entry["Layers"]
                ]
        return
    # An index can list itself, or one image many times. Each is read once, when its turn comes.
    waiting, known = ["index.json"], {"index.json"}
    looked = 0
    while waiting and looked < _MAX_DOCUMENTS:
        looked += 1
        document = archive.json(waiting.pop(0))
        if not isinstance(document, dict):
            continue
        if isinstance(document.get("layers"), list):
            yield f"image {looked}", [_blob(layer) for layer in document["layers"]]
        for descriptor in document.get("manifests") or []:
            platform = descriptor.get("platform") if isinstance(descriptor, dict) else None
            attests = (
                isinstance(platform, dict) and platform.get("os") == "unknown"
            )  # signatures and build records
            blob = _blob(descriptor)
            if blob and blob not in known and not attests and len(known) < _MAX_DOCUMENTS:
                known.add(blob)
                waiting.append(blob)


def _scan(archive: _Archive, location: str, scan_for: ScanFor) -> list[DiscoveryItem] | None:
    """Scan every image in an archive, or return None when it holds none."""
    images = list(_images(archive))
    if not images:
        return None
    items: list[DiscoveryItem] = []
    left = [_MAX_IMAGE_BYTES]
    for name, all_layers in images:
        # One layer twice in a row is the same as once. Docker does that with empty ones.
        different = [layer for layer, _ in groupby(all_layers)]
        layers = different[:_MAX_LAYERS]
        files: dict[str, _Found] = {}
        unread: list[str] = []
        where = location if len(images) == 1 else f"{location} [{name}]"
        if len(different) > _MAX_LAYERS:
            warnings.warn(
                f"{where} has {len(different)} layers, and only the first {_MAX_LAYERS} were read",
                RuntimeWarning,
                stacklevel=2,
            )
        for layer in layers:
            with archive.open(layer) as stream:
                try:
                    if stream is None:
                        raise tarfile.ReadError("it is not in the archive")
                    _add_layer(stream, files, scan_for(where), left)
                except _TooLarge:
                    warnings.warn(
                        f"{where} holds more than pqaudit unpacks, so the rest was left out",
                        RuntimeWarning,
                        stacklevel=2,
                    )
                    break
                except (tarfile.TarError, EOFError, OSError, ValueError, zlib.error) as exc:
                    unread.append("zstd needs Python 3.14 or newer" if _is_zstd(archive, layer) else str(exc))
        if unread:
            why = "; ".join(dict.fromkeys(unread))
            warnings.warn(
                f"{len(unread)} of {len(layers)} layers in {where} could not be read: {why}",
                RuntimeWarning,
                stacklevel=2,
            )
        items += _report(files, where)
    return items


def _is_zstd(archive: _Archive, layer: str) -> bool:
    with archive.open(layer) as stream:
        return stream is not None and stream.read(4) == b"\x28\xb5\x2f\xfd"


def scan_image_tar(tar: tarfile.TarFile, location: str, scan_for: ScanFor) -> list[DiscoveryItem] | None:
    return _scan(_Archive(tar=tar), location, scan_for)


def is_image_folder(folder: Path) -> bool:
    return (folder / "oci-layout").is_file() and (folder / "index.json").is_file()


def scan_image_folder(folder: Path, location: str, scan_for: ScanFor) -> list[DiscoveryItem]:
    return _scan(_Archive(folder=folder), location, scan_for) or []
