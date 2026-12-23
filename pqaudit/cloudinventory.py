"""Read-only inventory of keys in Google Cloud KMS and Azure Key Vault (experimental).

Keys that live in a cloud service are in no file, so a scan of a repository cannot see them. This
module asks the services which keys exist and says what they are. It only lists and reads. No key
material leaves the service, and nothing is created, changed or deleted.

Nothing has to be installed. Access comes from a short-lived token in the environment, which the
provider's own command line tool prints:

    export CLOUDSDK_AUTH_ACCESS_TOKEN="$(gcloud auth print-access-token)"
    export AZURE_ACCESS_TOKEN="$(az account get-access-token --resource https://vault.azure.net \\
        --query accessToken -o tsv)"

The token is sent to the provider and to nobody else, and is never stored or shown. This is marked
experimental because it was tested against recorded answers and not against a real account.
"""

from __future__ import annotations

import base64
from collections.abc import Iterator
import json
import os
import re
from typing import Any, Protocol
import urllib.error
from urllib.parse import quote, urlencode, urlsplit
import urllib.request

from .filescan import parse_x509_der
from .inventory import DiscoveryItem, make_discovery
from .kmsnames import read_key_name, read_key_type

__all__ = ["CloudInventoryError", "GetTransport", "collect_azure_inventory", "collect_gcp_inventory"]

_TIMEOUT = 10.0
_MAX_PAGES = 100
_MAX_ANSWER_BYTES = 8_000_000
_GOOGLE = "https://cloudkms.googleapis.com/v1/"
_AZURE_VERSION = "7.4"
# Vaults, then the Managed HSM, in the public cloud, in China and in the US government cloud.
_AZURE_HOSTS = (
    ".vault.azure.net", ".vault.azure.cn", ".vault.usgovcloudapi.net",
    ".managedhsm.azure.net", ".managedhsm.azure.cn", ".managedhsm.usgovcloudapi.net",
)  # fmt: skip


class CloudInventoryError(RuntimeError):
    """The service could not be asked, or it refused."""


class GetTransport(Protocol):
    """An HTTP GET. Tests replace it with recorded answers."""

    def get(self, url: str, headers: dict[str, str]) -> tuple[int, bytes]: ...


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect would carry the token to wherever it leads."""

    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


class _Urllib:
    def get(self, url: str, headers: dict[str, str]) -> tuple[int, bytes]:
        opener = urllib.request.build_opener(_NoRedirect)
        try:
            with opener.open(urllib.request.Request(url, headers=headers), timeout=_TIMEOUT) as answer:
                return answer.status, answer.read(_MAX_ANSWER_BYTES)
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read(100_000)
        except OSError as exc:
            raise CloudInventoryError(f"{urlsplit(url).netloc} cannot be reached: {exc}") from exc


def _ask(transport: GetTransport, token: str, url: str) -> dict[str, Any]:
    status, raw = transport.get(url, {"Authorization": f"Bearer {token}", "Accept": "application/json"})
    try:
        answer = json.loads(raw.decode("utf-8"))
    except (ValueError, RecursionError):
        answer = None
    place = url.partition("?")[0]
    if status != 200:
        problem = answer.get("error") if isinstance(answer, dict) else None
        said = str(problem.get("message", "")) if isinstance(problem, dict) else ""
        hint = ". The token may have expired" if status == 401 else ""
        raise CloudInventoryError(
            f"{place} answered with HTTP {status}{': ' + said[:300] if said else ''}{hint}"
        )
    if not isinstance(answer, dict):
        raise CloudInventoryError(f"{place} did not answer with JSON")
    return answer


def _dicts(value: object) -> list[dict[str, Any]]:
    return [one for one in value if isinstance(one, dict)] if isinstance(value, list) else []


def _token(names: tuple[str, ...], how: str) -> str:
    for name in names:
        token = os.environ.get(name, "").strip()
        if token:
            if re.search(r"\s", token):
                raise CloudInventoryError(f"{name} holds more than a token")
            return token
    raise CloudInventoryError(f"No access token found. Set {names[0]}, for example with: {how}")


# -- Google Cloud KMS --------------------------------------------------------------------------


def _google_pages(
    transport: GetTransport, token: str, path: str, field: str, **query: str
) -> Iterator[dict[str, Any]]:
    page = ""
    for _ in range(_MAX_PAGES):
        answer = _ask(
            transport,
            token,
            f"{_GOOGLE}{quote(path)}?{urlencode({**query, **({'pageToken': page} if page else {})})}",
        )
        yield from _dicts(answer.get(field))
        page = str(answer.get("nextPageToken") or "")
        if not page:
            return


def _google_key(transport: GetTransport, token: str, key: dict[str, Any]) -> Iterator[DiscoveryItem]:
    name, purpose = str(key.get("name", "")), str(key.get("purpose", ""))
    primary = key.get("primary")
    if purpose == "ENCRYPT_DECRYPT" and isinstance(primary, dict):  # its older versions only decrypt
        algorithms = [str(primary.get("algorithm", ""))]
    else:  # these have no primary version, and any that is enabled can be used
        versions = _google_pages(
            transport, token, f"{name}/cryptoKeyVersions", "cryptoKeyVersions", pageSize="500"
        )
        algorithms = [str(v.get("algorithm", "")) for v in versions if v.get("state") == "ENABLED"]
    for algorithm in dict.fromkeys(algorithms):
        known = read_key_name(algorithm)
        primitive, label = known or ("unknown", algorithm or "unknown")
        yield make_discovery(
            source="cloud_iac",
            location=f"gcp:kms:{name}",
            primitive=primitive,
            detail=f"Google Cloud KMS key ({purpose or 'purpose not given'}): {label}, `{algorithm}`",
        )


def collect_gcp_inventory(
    project: str,
    *,
    location: str | None = None,
    token: str | None = None,
    transport: GetTransport | None = None,
) -> tuple[DiscoveryItem, ...]:
    """List the keys of a Google Cloud project, in every location or in one. Experimental.

    Needs `cloudkms.locations.list`, `cloudkms.keyRings.list`, `cloudkms.cryptoKeys.list` and
    `cloudkms.cryptoKeyVersions.list`, which the role Cloud KMS Viewer has.
    """
    if not re.fullmatch(r"[a-z0-9][a-z0-9.:-]{1,99}", project):
        raise CloudInventoryError(f"This is not a Google Cloud project: {project}")
    if location is not None and not re.fullmatch(r"[a-z0-9-]{1,40}", location):
        raise CloudInventoryError(f"This is not a Google Cloud location: {location}")
    client = transport or _Urllib()
    access = token or _token(
        ("CLOUDSDK_AUTH_ACCESS_TOKEN", "GOOGLE_OAUTH_ACCESS_TOKEN"), "gcloud auth print-access-token"
    )
    if location:
        places = [f"projects/{project}/locations/{location}"]
    else:
        places = [
            str(p.get("name", ""))
            for p in _google_pages(client, access, f"projects/{project}/locations", "locations")
        ]
    found: list[DiscoveryItem] = []
    for place in places:
        for ring in _google_pages(client, access, f"{place}/keyRings", "keyRings", pageSize="500"):
            for key in _google_pages(
                client, access, f"{ring.get('name', '')}/cryptoKeys", "cryptoKeys", pageSize="500"
            ):
                found.extend(_google_key(client, access, key))
    return tuple(found)


# -- Azure Key Vault ---------------------------------------------------------------------------


def _vault_host(vault: str) -> str:
    """Accept a name or an address, but only one that belongs to Azure."""
    host = (urlsplit(vault).hostname or "") if "://" in vault else vault.lower().rstrip("/")
    if re.fullmatch(r"[a-z0-9-]{3,24}", host):
        host += _AZURE_HOSTS[0]
    name = next((host.removesuffix(end) for end in _AZURE_HOSTS if host.endswith(end)), "")
    if not re.fullmatch(r"[a-z0-9-]{3,24}", name):
        raise CloudInventoryError(f"This is not an Azure key vault: {vault}")
    return host


def _azure_pages(transport: GetTransport, token: str, host: str, what: str) -> Iterator[dict[str, Any]]:
    url = f"https://{host}/{what}?api-version={_AZURE_VERSION}"
    for _ in range(_MAX_PAGES):
        answer = _ask(transport, token, url)
        yield from _dicts(answer.get("value"))
        url = str(answer.get("nextLink") or "")
        if not url:
            return
        if urlsplit(url).scheme != "https" or urlsplit(url).netloc.lower() != host:
            raise CloudInventoryError(f"{host} pointed to another address for the next page")


def _modulus_bits(key: dict[str, Any]) -> int | None:
    text = str(key.get("n") or "")
    try:
        number = int.from_bytes(base64.urlsafe_b64decode(text + "=" * (-len(text) % 4)), "big")
    except ValueError:
        return None
    return number.bit_length() or None


def _azure_item(what: str, host: str, name: str, key: dict[str, Any], bits: int | None) -> DiscoveryItem:
    kty = str(key.get("kty", ""))
    known = read_key_type(kty, str(key.get("crv") or ""), bits)
    primitive, label = known or ("unknown", kty or "unknown")
    weak = "; classically weak < 2048 bits" if primitive == "rsa" and bits and bits < 2048 else ""
    where = ", kept in an HSM" if kty.upper().endswith("-HSM") else ""
    return make_discovery(
        source="cloud_iac" if what == "key" else "certificate",
        location=f"azure:{host}:{what}:{name}",
        primitive=primitive,
        detail=f"Azure Key Vault {what} `{name}`{where} ({label}{weak})",
    )


def _enabled(entry: dict[str, Any]) -> bool:
    attributes = entry.get("attributes")
    return not (isinstance(attributes, dict) and attributes.get("enabled") is False)


def collect_azure_inventory(
    vault: str, *, token: str | None = None, transport: GetTransport | None = None
) -> tuple[DiscoveryItem, ...]:
    """List the enabled keys and certificates of one vault or Managed HSM. Experimental.

    Needs the permissions to list and get keys and certificates, which the role Key Vault Reader has.
    """
    host = _vault_host(vault)
    client = transport or _Urllib()
    access = token or _token(
        ("AZURE_ACCESS_TOKEN",),
        "az account get-access-token --resource https://vault.azure.net --query accessToken -o tsv",
    )
    found: list[DiscoveryItem] = []
    for entry in _azure_pages(client, access, host, "keys"):
        name = str(entry.get("kid", "")).partition("/keys/")[2].partition("/")[0]
        if not name or not _enabled(entry) or entry.get("managed"):  # a managed key belongs to a certificate
            continue
        answer = _ask(
            client, access, f"https://{host}/keys/{quote(name, safe='')}?api-version={_AZURE_VERSION}"
        )
        key = answer.get("key")
        if isinstance(key, dict):
            found.append(_azure_item("key", host, name, key, _modulus_bits(key)))
    if ".managedhsm." in host:  # holds keys only
        return tuple(found)
    for entry in _azure_pages(client, access, host, "certificates"):
        name = str(entry.get("id", "")).partition("/certificates/")[2].partition("/")[0]
        if not name or not _enabled(entry):
            continue
        answer = _ask(
            client, access, f"https://{host}/certificates/{quote(name, safe='')}?api-version={_AZURE_VERSION}"
        )
        policy = answer.get("policy")
        key = policy.get("key_props") if isinstance(policy, dict) else None
        if isinstance(key, dict):
            size = key.get("key_size")
            found.append(_azure_item("certificate", host, name, key, size if isinstance(size, int) else None))
        try:
            signed_with = parse_x509_der(base64.b64decode(str(answer.get("cer") or "")))[2]
        except ValueError:
            continue
        if signed_with in ("sha-1", "md5"):
            found.append(
                make_discovery(
                    source="certificate",
                    location=f"azure:{host}:certificate:{name}",
                    primitive=signed_with,
                    detail=f"Azure Key Vault certificate `{name}` is signed with {signed_with.upper()}",
                )
            )
    return tuple(found)
