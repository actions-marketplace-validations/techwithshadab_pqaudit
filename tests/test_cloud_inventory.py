"""Google Cloud KMS and Azure Key Vault, against recorded answers and a local web server."""

from __future__ import annotations

import base64
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import threading
from urllib.parse import parse_qs, urlsplit

import pytest

from pqaudit import cloudinventory
from pqaudit.cli import main
from pqaudit.cloudinventory import CloudInventoryError, collect_azure_inventory, collect_gcp_inventory
from pqaudit.kmsnames import read_go_name, read_key_name, read_key_type
from pqaudit.risk import build_remediation_plan

RING = "projects/shop/locations/europe-west1/keyRings/main"


class Recorded:
    """Answers by path, a list of them for paths that have several pages."""

    def __init__(self, answers: dict[str, object]) -> None:
        self.answers, self.asked = answers, []

    def get(self, url: str, headers: dict[str, str]) -> tuple[int, bytes]:
        parts = urlsplit(url)
        self.asked.append(url)
        assert headers["Authorization"] == "Bearer secret-token"
        assert parts.scheme == "https"
        answer = self.answers.get(parts.path, {})
        if isinstance(answer, list):
            answer = answer[int(parse_qs(parts.query).get("pageToken", ["0"])[0])]
        if isinstance(answer, tuple):
            return answer[0], json.dumps(answer[1]).encode()
        return 200, json.dumps(answer).encode()


def google() -> Recorded:
    version = f"/v1/{RING}/cryptoKeys"
    return Recorded({
        "/v1/projects/shop/locations": [
            {"locations": [{"name": "projects/shop/locations/europe-west1"}], "nextPageToken": "1"},
            {"locations": [{"name": "projects/shop/locations/global"}]},
        ],
        "/v1/projects/shop/locations/europe-west1/keyRings": {"keyRings": [{"name": RING}]},
        "/v1/projects/shop/locations/global/keyRings": {},
        version: {"cryptoKeys": [
            {"name": f"{RING}/cryptoKeys/disk", "purpose": "ENCRYPT_DECRYPT",
             "primary": {"algorithm": "GOOGLE_SYMMETRIC_ENCRYPTION", "state": "ENABLED"}},
            {"name": f"{RING}/cryptoKeys/sign", "purpose": "ASYMMETRIC_SIGN",
             "versionTemplate": {"algorithm": "PQ_SIGN_ML_DSA_65"}},
            {"name": f"{RING}/cryptoKeys/unwrap", "purpose": "ASYMMETRIC_DECRYPT"},
            {"name": f"{RING}/cryptoKeys/later", "purpose": "KEY_ENCAPSULATION"},
        ]},
        f"{version}/sign/cryptoKeyVersions": {"cryptoKeyVersions": [
            {"algorithm": "EC_SIGN_P256_SHA256", "state": "ENABLED"},
            {"algorithm": "EC_SIGN_P256_SHA256", "state": "ENABLED"},
            {"algorithm": "PQ_SIGN_ML_DSA_65", "state": "ENABLED"},
            {"algorithm": "RSA_SIGN_PSS_2048_SHA256", "state": "DESTROYED"},
        ]},
        f"{version}/unwrap/cryptoKeyVersions": {"cryptoKeyVersions": [{"algorithm": "RSA_DECRYPT_OAEP_2048_SHA256", "state": "ENABLED"}]},
        f"{version}/later/cryptoKeyVersions": {"cryptoKeyVersions": [{"algorithm": "SOMETHING_NEW", "state": "ENABLED"}]},
    })  # fmt: skip


def test_google_keys_are_what_can_be_used_now() -> None:
    """A signing key can hold several versions, and the old ones still sign until they are disabled."""
    items = collect_gcp_inventory("shop", token="secret-token", transport=google())
    assert [(i.location.rpartition("/")[2], i.primitive) for i in items] == [
        ("disk", "aes-256"), ("sign", "ecdsa"), ("sign", "ml-dsa-65"), ("unwrap", "rsa"), ("later", "unknown"),
    ]  # fmt: skip
    assert items[1].location == f"gcp:kms:{RING}/cryptoKeys/sign"
    priorities = {e.item.primitive: e.priority.value for e in build_remediation_plan(items)}
    assert priorities["ml-dsa-65"] == "OK"
    assert priorities["ecdsa"] == "P2"


def test_google_can_be_limited_to_one_location() -> None:
    client = google()
    assert (
        len(collect_gcp_inventory("shop", location="europe-west1", token="secret-token", transport=client))
        == 5
    )
    assert not any(url.endswith("/locations") for url in client.asked)
    assert collect_gcp_inventory("shop", location="global", token="secret-token", transport=google()) == ()


def number(bits: int) -> str:
    return base64.urlsafe_b64encode((1 << (bits - 1) | 1).to_bytes(bits // 8, "big")).rstrip(b"=").decode()


def azure() -> Recorded:
    vault = "https://shop.vault.azure.net"
    return Recorded({
        "/keys": {"value": [
            {"kid": f"{vault}/keys/web", "attributes": {"enabled": True}},
            {"kid": f"{vault}/keys/sign", "attributes": {"enabled": True}},
            {"kid": f"{vault}/keys/off", "attributes": {"enabled": False}},
            {"kid": f"{vault}/keys/tls", "attributes": {"enabled": True}, "managed": True},
        ], "nextLink": f"{vault}/keys-2?api-version=7.4&$skiptoken=x"},
        "/keys-2": {"value": [{"kid": f"{vault}/keys/chain"}, {"kid": f"{vault}/keys/old"}]},
        "/keys/web": {"key": {"kty": "RSA", "n": number(3072), "e": "AQAB"}},
        "/keys/sign": {"key": {"kty": "EC-HSM", "crv": "P-384"}},
        "/keys/chain": {"key": {"kty": "EC", "crv": "P-256K"}},
        "/keys/old": {"key": {"kty": "RSA", "n": number(1024)}},
        "/keys/tls": {"key": {"kty": "RSA", "n": number(2048)}},  # listed with its certificate
        "/certificates": {"value": [{"id": f"{vault}/certificates/tls", "attributes": {"enabled": True}}]},
        "/certificates/tls": {"policy": {"key_props": {"kty": "RSA", "key_size": 2048}}, "cer": "AAAA"},
    })  # fmt: skip


def test_azure_keys_and_certificates() -> None:
    items = collect_azure_inventory("shop", token="secret-token", transport=azure())
    assert [(i.location.removeprefix("azure:shop.vault.azure.net:"), i.primitive) for i in items] == [
        ("key:web", "rsa"), ("key:sign", "ecdsa"), ("key:chain", "secp256k1"), ("key:old", "rsa"), ("certificate:tls", "rsa"),
    ]  # fmt: skip
    details = [i.detail for i in items]
    assert "RSA-3072" in details[0]
    assert "kept in an HSM (P-384)" in details[1]
    assert "classically weak" in details[3]


def test_a_managed_hsm_holds_no_certificates() -> None:
    client = Recorded({"/keys": {"value": []}})
    assert (
        collect_azure_inventory("https://shop.managedhsm.azure.net/", token="secret-token", transport=client)
        == ()
    )
    assert [urlsplit(url).path for url in client.asked] == ["/keys"]


@pytest.mark.parametrize(
    "vault",
    [
        "https://example.com",
        "shop.vault.azure.net.example.com",
        "a/b",
        "",
        "https://vault.azure.net",
        "x.y.vault.azure.net",
        "shop@example.com",
    ],
)
def test_the_token_goes_to_azure_only(vault: str) -> None:
    client = azure()
    with pytest.raises(CloudInventoryError, match="not an Azure key vault"):
        collect_azure_inventory(vault, token="secret-token", transport=client)
    assert client.asked == []


def test_a_next_page_somewhere_else_is_not_followed() -> None:
    client = Recorded({"/keys": {"value": [], "nextLink": "https://example.com/keys"}})
    with pytest.raises(CloudInventoryError, match="another address"):
        collect_azure_inventory("shop", token="secret-token", transport=client)
    assert len(client.asked) == 1


@pytest.mark.parametrize("project", ["../../v1/other", "a b", "", "Shop", "x?y"])
def test_a_project_name_cannot_change_the_address(project: str) -> None:
    client = google()
    with pytest.raises(CloudInventoryError, match="not a Google Cloud project"):
        collect_gcp_inventory(project, token="secret-token", transport=client)
    assert client.asked == []


def test_a_refusal_is_said_without_the_token() -> None:
    client = Recorded(
        {"/v1/projects/shop/locations": (403, {"error": {"message": "Cloud KMS API is disabled"}})}
    )
    with pytest.raises(CloudInventoryError) as error:
        collect_gcp_inventory("shop", token="secret-token", transport=client)
    assert "HTTP 403: Cloud KMS API is disabled" in str(error.value)
    assert "secret-token" not in str(error.value)


def test_no_token_says_how_to_get_one(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    for name in ("CLOUDSDK_AUTH_ACCESS_TOKEN", "GOOGLE_OAUTH_ACCESS_TOKEN", "AZURE_ACCESS_TOKEN"):
        monkeypatch.delenv(name, raising=False)
    assert main(["audit", "--no-env", "--gcp-project", "shop"]) == 2
    assert "gcloud auth print-access-token" in capsys.readouterr().err
    assert main(["audit", "--no-env", "--azure-vault", "shop"]) == 2
    assert "az account get-access-token" in capsys.readouterr().err


def test_the_command_line_reports_what_was_found(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("CLOUDSDK_AUTH_ACCESS_TOKEN", "secret-token\n")
    monkeypatch.setenv("AZURE_ACCESS_TOKEN", "secret-token")
    clients = iter([google(), azure()])
    monkeypatch.setattr(cloudinventory, "_Urllib", lambda: next(clients))
    assert (
        main(["audit", "--no-env", "--gcp-project", "shop", "--azure-vault", "shop", "--format", "json"]) == 0
    )
    out = capsys.readouterr().out
    assert len(json.loads(out)["remediation_plan"]) == 10
    assert "secret-token" not in out


def test_the_real_client_does_not_follow_redirects(monkeypatch: pytest.MonkeyPatch) -> None:
    """urllib would send the token along to wherever a redirect leads."""
    seen: list[tuple[str, str | None]] = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            seen.append((self.path, self.headers["Authorization"]))
            self.send_response(302 if self.path == "/start" else 200)
            if self.path == "/start":
                self.send_header("Location", "/stolen")
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"{}")

        def log_message(self, *args: object) -> None:
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        client = cloudinventory._Urllib()
        base = f"http://127.0.0.1:{server.server_port}"
        assert client.get(f"{base}/start", {"Authorization": "Bearer t"})[0] == 302
        assert client.get(f"{base}/fine", {"Authorization": "Bearer t"}) == (200, b"{}")
    finally:
        server.shutdown()
        server.server_close()
    assert seen == [("/start", "Bearer t"), ("/fine", "Bearer t")]
    with pytest.raises(CloudInventoryError, match="cannot be reached"):
        client.get(f"{base}/gone", {})


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("RSA_2048", ("rsa", "RSA-2048")),
        ("RSA_DECRYPT_OAEP_4096_SHA1", ("rsa", "RSA-4096 with SHA-1")),
        ("RSA_SIGN_RAW_PKCS1_3072", ("rsa", "RSA-3072")),
        ("RSASSA_PKCS1_V1_5_SHA_512", ("rsa", "RSA")),
        ("RSAES_OAEP_SHA_1", ("rsa", "RSA")),
        ("EC_prime256v1", ("ecdsa", "P-256")),
        ("ECC_NIST_EDWARDS25519", ("ed25519", "Ed25519")),
        ("EC_SIGN_SECP256K1_SHA256", ("secp256k1", "secp256k1")),
        ("HMAC_SHA1", ("hmac-sha-1", "HMAC-SHA-1")),
        ("HMAC_384", ("hmac", "HMAC-SHA-384")),
        ("ML_KEM_768", ("ml-kem-768", "ML-KEM-768")),
        ("PQ_SIGN_ML_DSA_87_EXTERNAL_MU", ("ml-dsa-87", "ML-DSA-87")),
        ("PQ_SIGN_HASH_SLH_DSA_SHA2_128S_SHA256", ("slh-dsa", "SLH-DSA-SHA2-128s")),
        ("KEM_XWING", ("x-wing", "X-Wing")),
        ("AES_256_KWP", ("aes-256", "AES-256")),
        ("EXTERNAL_SYMMETRIC_ENCRYPTION", None),
        ("RSA", None),
        ("ENCRYPT_DECRYPT", None),
    ],
)
def test_names_of_key_services(name: str, expected: tuple[str, str] | None) -> None:
    assert read_key_name(name) == expected


def test_names_in_go_and_json_web_keys() -> None:
    assert read_go_name("types.KeySpecRsa2048".partition(".")[2]) == ("rsa", "RSA-2048")
    assert read_go_name("KeySpecMlDsa65") == ("ml-dsa-65", "ML-DSA-65")
    assert read_go_name("CryptoKeyVersion_EC_SIGN_P384_SHA384") == ("ecdsa", "P-384")
    assert read_go_name("KeyUsageTypeSignVerify") is None
    assert read_key_type("oct-HSM", bits=256) == ("aes-256", "AES-256")
    assert read_key_type("RSA-HSM", bits=2048) == ("rsa", "RSA-2048")
    assert read_key_type("something") is None
