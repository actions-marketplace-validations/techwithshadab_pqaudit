"""AWS Signature Version 4 request signing, using only the standard library.

pqaudit has no runtime dependencies, so reaching an AWS control plane means
signing requests directly rather than delegating to an SDK. The algorithm is
specified by AWS and has published test vectors; `tests/test_awssig.py` checks
this implementation against them.

Only what read-only inventory needs is implemented: header-signed requests
with a known payload. Chunked uploads and pre-signed URLs are out of scope.
"""

from __future__ import annotations

import hashlib
import hmac
from datetime import datetime, timezone
from urllib.parse import quote

__all__ = ["AwsCredentials", "sign_request", "signing_key", "canonical_request"]

_ALGORITHM = "AWS4-HMAC-SHA256"


class AwsCredentials:
    """An access key pair, optionally with a session token."""

    __slots__ = ("access_key", "secret_key", "session_token")

    def __init__(self, access_key: str, secret_key: str, session_token: str | None = None) -> None:
        self.access_key = access_key
        self.secret_key = secret_key
        self.session_token = session_token

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"AwsCredentials(access_key={self.access_key!r}, secret_key=***)"


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _hmac(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def signing_key(secret_key: str, date_stamp: str, region: str, service: str) -> bytes:
    """Derive the SigV4 signing key: kSecret -> kDate -> kRegion -> kService -> kSigning."""
    k_date = _hmac(f"AWS4{secret_key}".encode("utf-8"), date_stamp)
    k_region = _hmac(k_date, region)
    k_service = _hmac(k_region, service)
    return _hmac(k_service, "aws4_request")


def _canonical_uri(path: str) -> str:
    if not path:
        return "/"
    # Each segment is URI-encoded; the slashes separating them are not.
    return "/".join(quote(seg, safe="-_.~") for seg in path.split("/")) or "/"


def _canonical_query(query: dict[str, str] | None) -> str:
    if not query:
        return ""
    parts = [
        f"{quote(k, safe='-_.~')}={quote(v, safe='-_.~')}" for k, v in sorted(query.items())
    ]
    return "&".join(parts)


def canonical_request(
    method: str,
    path: str,
    query: dict[str, str] | None,
    headers: dict[str, str],
    payload: bytes,
) -> tuple[str, str]:
    """Build the canonical request and its signed-header list."""
    lowered = {k.lower().strip(): " ".join(str(v).split()) for k, v in headers.items()}
    signed = ";".join(sorted(lowered))
    canonical_headers = "".join(f"{k}:{lowered[k]}\n" for k in sorted(lowered))
    creq = "\n".join(
        [
            method.upper(),
            _canonical_uri(path),
            _canonical_query(query),
            canonical_headers,
            signed,
            _sha256_hex(payload),
        ]
    )
    return creq, signed


def sign_request(
    *,
    credentials: AwsCredentials,
    method: str,
    host: str,
    region: str,
    service: str,
    path: str = "/",
    query: dict[str, str] | None = None,
    headers: dict[str, str] | None = None,
    payload: bytes = b"",
    now: datetime | None = None,
) -> dict[str, str]:
    """Return the headers required to authenticate one request."""
    moment = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    amz_date = moment.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = moment.strftime("%Y%m%d")

    all_headers: dict[str, str] = dict(headers or {})
    all_headers.setdefault("host", host)
    all_headers["x-amz-date"] = amz_date
    if credentials.session_token:
        all_headers["x-amz-security-token"] = credentials.session_token

    creq, signed = canonical_request(method, path, query, all_headers, payload)
    scope = f"{date_stamp}/{region}/{service}/aws4_request"
    to_sign = "\n".join([_ALGORITHM, amz_date, scope, _sha256_hex(creq.encode("utf-8"))])
    signature = hmac.new(
        signing_key(credentials.secret_key, date_stamp, region, service),
        to_sign.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()

    all_headers["Authorization"] = (
        f"{_ALGORITHM} Credential={credentials.access_key}/{scope}, "
        f"SignedHeaders={signed}, Signature={signature}"
    )
    return all_headers
