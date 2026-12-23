"""Read-only inventory of AWS cryptographic control planes (experimental).

Keys and certificates managed by a cloud provider never appear in source code
or configuration, so a repository scan cannot see them. This module asks the
KMS and ACM APIs what exists and classifies the algorithms they report.

It is read-only: only List and Describe calls are made, and nothing is created,
changed or deleted. Credentials are read from the environment and never stored
or logged.

The transport is injectable so the whole module is testable against recorded
API responses. It is marked experimental until exercised against a real
account: it is unit-tested, not integration-tested.
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from typing import Any, Callable, Protocol

from .awssig import AwsCredentials, sign_request
from .inventory import DiscoveryItem, make_discovery

__all__ = [
    "Transport",
    "UrllibTransport",
    "credentials_from_environment",
    "collect_aws_inventory",
    "AwsInventoryError",
]

_TIMEOUT = 10.0
_MAX_PAGES = 20


class AwsInventoryError(RuntimeError):
    """A control-plane request failed."""


class Transport(Protocol):
    """Minimal HTTP POST used for signed API calls."""

    def post(self, url: str, headers: dict[str, str], body: bytes) -> tuple[int, bytes]:
        ...


class UrllibTransport:
    """Standard-library transport. No third-party HTTP client is required."""

    def post(self, url: str, headers: dict[str, str], body: bytes) -> tuple[int, bytes]:
        req = urllib.request.Request(url, data=body, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=_TIMEOUT) as resp:
                return resp.status, resp.read()
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read()
        except OSError as exc:
            raise AwsInventoryError(f"request to {url} failed: {exc}") from exc


def credentials_from_environment() -> AwsCredentials | None:
    """Read standard AWS environment variables, or return None if unset."""
    access = os.environ.get("AWS_ACCESS_KEY_ID")
    secret = os.environ.get("AWS_SECRET_ACCESS_KEY")
    if not access or not secret:
        return None
    return AwsCredentials(access, secret, os.environ.get("AWS_SESSION_TOKEN") or None)


def _call(
    transport: Transport,
    credentials: AwsCredentials,
    *,
    service: str,
    region: str,
    target: str,
    payload: dict[str, Any],
) -> dict[str, Any]:
    host = f"{service}.{region}.amazonaws.com"
    body = json.dumps(payload).encode("utf-8")
    headers = sign_request(
        credentials=credentials,
        method="POST",
        host=host,
        region=region,
        service=service,
        path="/",
        headers={
            "content-type": "application/x-amz-json-1.1",
            "x-amz-target": target,
        },
        payload=body,
    )
    status, raw = transport.post(f"https://{host}/", headers, body)
    if status != 200:
        raise AwsInventoryError(f"{target} returned HTTP {status}: {raw[:200]!r}")
    try:
        return json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise AwsInventoryError(f"{target} returned a malformed response: {exc}") from exc


# AWS algorithm identifiers mapped to the primitives pqaudit classifies.
_KEY_SPECS: dict[str, tuple[str, str]] = {
    "RSA_2048": ("rsa", "RSA-2048"),
    "RSA_3072": ("rsa", "RSA-3072"),
    "RSA_4096": ("rsa", "RSA-4096"),
    "ECC_NIST_P256": ("ecdsa", "NIST P-256"),
    "ECC_NIST_P384": ("ecdsa", "NIST P-384"),
    "ECC_NIST_P521": ("ecdsa", "NIST P-521"),
    "ECC_SECG_P256K1": ("secp256k1", "secp256k1"),
    "SYMMETRIC_DEFAULT": ("aes-256", "AES-256-GCM"),
    "HMAC_224": ("sha-256", "HMAC-SHA224"),
    "HMAC_256": ("sha-256", "HMAC-SHA256"),
    "HMAC_384": ("sha-384", "HMAC-SHA384"),
    "HMAC_512": ("sha-512", "HMAC-SHA512"),
    "SM2": ("ecdsa", "SM2"),
}

_ACM_KEY_ALGORITHMS: dict[str, tuple[str, str]] = {
    "RSA_1024": ("rsa", "RSA-1024"),
    "RSA_2048": ("rsa", "RSA-2048"),
    "RSA_3072": ("rsa", "RSA-3072"),
    "RSA_4096": ("rsa", "RSA-4096"),
    "EC_prime256v1": ("ecdsa", "NIST P-256"),
    "EC_secp384r1": ("ecdsa", "NIST P-384"),
    "EC_secp521r1": ("ecdsa", "NIST P-521"),
}

_WEAK_SIGNATURE_ALGORITHMS = {
    "SHA1WITHRSA": "sha-1",
    "SHA1WITHECDSA": "sha-1",
    "MD5WITHRSA": "md5",
}


def _rsa_detail(base: str, label: str) -> str:
    """Reuse the marker risk.py scores weak RSA on."""
    if label.startswith("RSA-"):
        try:
            bits = int(label.split("-", 1)[1])
        except ValueError:
            return base
        if bits < 2048:
            return f"{base} ({label}; classically weak < 2048 bits)"
    return f"{base} ({label})"


def _inventory_kms(
    transport: Transport, credentials: AwsCredentials, region: str
) -> list[DiscoveryItem]:
    items: list[DiscoveryItem] = []
    marker: str | None = None
    for _ in range(_MAX_PAGES):
        payload: dict[str, Any] = {"Limit": 100}
        if marker:
            payload["Marker"] = marker
        listing = _call(
            transport, credentials, service="kms", region=region,
            target="TrentService.ListKeys", payload=payload,
        )
        for entry in listing.get("Keys") or []:
            key_id = entry.get("KeyId")
            if not key_id:
                continue
            described = _call(
                transport, credentials, service="kms", region=region,
                target="TrentService.DescribeKey", payload={"KeyId": key_id},
            )
            meta = described.get("KeyMetadata") or {}
            if meta.get("KeyManager") == "AWS":
                continue  # AWS-managed keys are not the customer's to rotate
            spec = meta.get("KeySpec") or meta.get("CustomerMasterKeySpec") or "SYMMETRIC_DEFAULT"
            primitive, label = _KEY_SPECS.get(spec, ("unknown", spec))
            usage = meta.get("KeyUsage", "ENCRYPT_DECRYPT")
            items.append(
                make_discovery(
                    source="cloud_iac",
                    location=f"aws:kms:{region}:{key_id}",
                    primitive=primitive,
                    detail=_rsa_detail(f"AWS KMS customer key ({usage})", label),
                    confidence="high",
                )
            )
        marker = listing.get("NextMarker") if listing.get("Truncated") else None
        if not marker:
            break
    return items


def _inventory_acm(
    transport: Transport, credentials: AwsCredentials, region: str
) -> list[DiscoveryItem]:
    items: list[DiscoveryItem] = []
    token: str | None = None
    for _ in range(_MAX_PAGES):
        payload: dict[str, Any] = {"MaxItems": 100}
        if token:
            payload["NextToken"] = token
        listing = _call(
            transport, credentials, service="acm", region=region,
            target="CertificateManager.ListCertificates", payload=payload,
        )
        for summary in listing.get("CertificateSummaryList") or []:
            arn = summary.get("CertificateArn")
            if not arn:
                continue
            described = _call(
                transport, credentials, service="acm", region=region,
                target="CertificateManager.DescribeCertificate",
                payload={"CertificateArn": arn},
            )
            cert = described.get("Certificate") or {}
            domain = cert.get("DomainName", "unknown")
            algorithm = cert.get("KeyAlgorithm", "")
            primitive, label = _ACM_KEY_ALGORITHMS.get(algorithm, ("unknown", algorithm or "unknown"))
            in_use = bool(cert.get("InUseBy"))
            items.append(
                make_discovery(
                    source="certificate",
                    location=f"aws:acm:{region}:{domain}",
                    primitive=primitive,
                    detail=_rsa_detail(f"AWS ACM certificate for {domain}", label),
                    internet_facing=in_use,
                    confidence="high",
                )
            )
            signature = (cert.get("SignatureAlgorithm") or "").upper()
            weak = _WEAK_SIGNATURE_ALGORITHMS.get(signature)
            if weak:
                items.append(
                    make_discovery(
                        source="certificate",
                        location=f"aws:acm:{region}:{domain}",
                        primitive=weak,
                        detail=f"AWS ACM certificate for {domain} signed with {signature}",
                        internet_facing=in_use,
                        confidence="high",
                    )
                )
        token = listing.get("NextToken")
        if not token:
            break
    return items


_COLLECTORS: dict[str, Callable[[Transport, AwsCredentials, str], list[DiscoveryItem]]] = {
    "kms": _inventory_kms,
    "acm": _inventory_acm,
}


def collect_aws_inventory(
    region: str,
    *,
    credentials: AwsCredentials | None = None,
    transport: Transport | None = None,
    services: tuple[str, ...] = ("kms", "acm"),
) -> tuple[DiscoveryItem, ...]:
    """Inventory AWS cryptographic assets read-only. Experimental."""
    creds = credentials or credentials_from_environment()
    if creds is None:
        raise AwsInventoryError(
            "No AWS credentials found. Set AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY "
            "(and AWS_SESSION_TOKEN if using temporary credentials)."
        )
    client = transport or UrllibTransport()
    found: list[DiscoveryItem] = []
    for name in services:
        collector = _COLLECTORS.get(name)
        if collector is None:
            raise AwsInventoryError(f"Unknown AWS service: {name}. Known: kms, acm.")
        found.extend(collector(client, creds, region))
    return tuple(found)
