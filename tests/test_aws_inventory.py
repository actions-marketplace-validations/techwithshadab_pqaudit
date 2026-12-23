"""AWS SigV4 signing and read-only control-plane inventory (experimental feature)."""

from __future__ import annotations

import json
from datetime import datetime, timezone

import pytest

from pqaudit.awsinventory import (
    AwsInventoryError,
    collect_aws_inventory,
    credentials_from_environment,
)
from pqaudit.awssig import AwsCredentials, sign_request, signing_key

CREDS = AwsCredentials("AKIDEXAMPLE", "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY")
WHEN = datetime(2015, 8, 30, 12, 36, 0, tzinfo=timezone.utc)


class TestSigV4AgainstPublishedVectors:
    """Signing is implemented from the spec, so it is checked against AWS's vectors."""

    def test_signing_key_derivation(self) -> None:
        """The worked example from the AWS documentation."""
        got = signing_key(
            "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", "20120215", "us-east-1", "iam"
        ).hex()
        assert got == "f4780e2d9f65fa895f9c67b32ce1baf0b0d8a43505a000a1a9e090d414db404d"

    def test_get_vanilla(self) -> None:
        """The get-vanilla case from the SigV4 test suite."""
        headers = sign_request(
            credentials=CREDS, method="GET", host="example.amazonaws.com",
            region="us-east-1", service="service", path="/", now=WHEN,
        )
        assert headers["Authorization"] == (
            "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, "
            "SignedHeaders=host;x-amz-date, "
            "Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
        )

    def test_session_token_is_signed(self) -> None:
        creds = AwsCredentials("AKIDEXAMPLE", "secret", "token-value")
        headers = sign_request(
            credentials=creds, method="POST", host="kms.eu-west-1.amazonaws.com",
            region="eu-west-1", service="kms", now=WHEN,
        )
        assert headers["x-amz-security-token"] == "token-value"
        assert "x-amz-security-token" in headers["Authorization"]

    def test_body_changes_the_signature(self) -> None:
        def sign(payload: bytes) -> str:
            return sign_request(
                credentials=CREDS, method="POST", host="kms.us-east-1.amazonaws.com",
                region="us-east-1", service="kms", payload=payload, now=WHEN,
            )["Authorization"]

        assert sign(b'{"a":1}') != sign(b'{"a":2}')

    def test_the_secret_is_never_in_the_repr(self) -> None:
        assert "wJalr" not in repr(CREDS)


class FakeTransport:
    """Replays recorded AWS responses and records what was requested."""

    def __init__(self, responses: dict[str, list[dict]]) -> None:
        self._responses = {k: list(v) for k, v in responses.items()}
        self.targets: list[str] = []
        self.methods: list[str] = []

    def post(self, url: str, headers: dict[str, str], body: bytes) -> tuple[int, bytes]:
        target = headers["x-amz-target"]
        self.targets.append(target)
        self.methods.append("POST")
        assert "Authorization" in headers, "every call must be signed"
        queue = self._responses.get(target)
        if not queue:
            raise AssertionError(f"unexpected call to {target}")
        return 200, json.dumps(queue.pop(0)).encode("utf-8")


KMS_RESPONSES = {
    "TrentService.ListKeys": [
        {"Keys": [{"KeyId": "key-rsa"}, {"KeyId": "key-ec"}, {"KeyId": "key-aws"}], "Truncated": False}
    ],
    "TrentService.DescribeKey": [
        {"KeyMetadata": {"KeyId": "key-rsa", "KeySpec": "RSA_2048", "KeyUsage": "SIGN_VERIFY", "KeyManager": "CUSTOMER"}},
        {"KeyMetadata": {"KeyId": "key-ec", "KeySpec": "ECC_NIST_P256", "KeyUsage": "SIGN_VERIFY", "KeyManager": "CUSTOMER"}},
        {"KeyMetadata": {"KeyId": "key-aws", "KeySpec": "SYMMETRIC_DEFAULT", "KeyManager": "AWS"}},
    ],
}

ACM_RESPONSES = {
    "CertificateManager.ListCertificates": [
        {"CertificateSummaryList": [{"CertificateArn": "arn:aws:acm:::certificate/a"}]}
    ],
    "CertificateManager.DescribeCertificate": [
        {"Certificate": {"DomainName": "example.com", "KeyAlgorithm": "RSA_1024",
                         "SignatureAlgorithm": "SHA1WITHRSA", "InUseBy": ["arn:elb"]}}
    ],
}


class TestKmsInventory:
    def test_customer_keys_are_classified(self) -> None:
        t = FakeTransport(KMS_RESPONSES)
        items = collect_aws_inventory("eu-west-1", credentials=CREDS, transport=t, services=("kms",))
        by_primitive = {i.primitive for i in items}
        assert "rsa" in by_primitive
        assert "ecdsa" in by_primitive

    def test_aws_managed_keys_are_skipped(self) -> None:
        """A customer cannot rotate an AWS-managed key, so it is not their debt."""
        t = FakeTransport(KMS_RESPONSES)
        items = collect_aws_inventory("eu-west-1", credentials=CREDS, transport=t, services=("kms",))
        assert not [i for i in items if "key-aws" in i.location]

    def test_location_identifies_the_key(self) -> None:
        t = FakeTransport(KMS_RESPONSES)
        items = collect_aws_inventory("eu-west-1", credentials=CREDS, transport=t, services=("kms",))
        assert any(i.location == "aws:kms:eu-west-1:key-rsa" for i in items)


    def test_newer_kinds_of_keys_are_known(self) -> None:
        """These used to be reported as unknown, post-quantum keys among them."""
        specs = {"ML_DSA_65": "ml-dsa-65", "ML_KEM_768": "ml-kem-768", "ECC_NIST_EDWARDS25519": "ed25519", "HMAC_384": "hmac"}
        t = FakeTransport({
            "TrentService.ListKeys": [{"Keys": [{"KeyId": spec} for spec in specs], "Truncated": False}],
            "TrentService.DescribeKey": [{"KeyMetadata": {"KeySpec": spec, "KeyManager": "CUSTOMER"}} for spec in specs],
        })  # fmt: skip
        items = collect_aws_inventory("eu-west-1", credentials=CREDS, transport=t, services=("kms",))
        assert [i.primitive for i in items] == list(specs.values())


class TestAcmInventory:
    def test_both_ways_to_write_an_algorithm_are_read(self) -> None:
        for written, primitive in (("RSA-2048", "rsa"), ("RSA_2048", "rsa"), ("EC-prime256v1", "ecdsa"), ("EC_secp384r1", "ecdsa")):
            t = FakeTransport({
                **ACM_RESPONSES,
                "CertificateManager.DescribeCertificate": [{"Certificate": {"DomainName": "a.example", "KeyAlgorithm": written}}],
            })  # fmt: skip
            (item,) = collect_aws_inventory("us-east-1", credentials=CREDS, transport=t, services=("acm",))
            assert item.primitive == primitive

    def test_weak_rsa_certificate_is_marked(self) -> None:
        t = FakeTransport(ACM_RESPONSES)
        items = collect_aws_inventory("us-east-1", credentials=CREDS, transport=t, services=("acm",))
        rsa = [i for i in items if i.primitive == "rsa"][0]
        assert "RSA-1024" in rsa.detail
        assert "classically weak < 2048 bits" in rsa.detail

    def test_weak_signature_algorithm_is_a_separate_finding(self) -> None:
        t = FakeTransport(ACM_RESPONSES)
        items = collect_aws_inventory("us-east-1", credentials=CREDS, transport=t, services=("acm",))
        assert any(i.primitive == "sha-1" for i in items)

    def test_a_certificate_in_use_is_internet_facing(self) -> None:
        t = FakeTransport(ACM_RESPONSES)
        items = collect_aws_inventory("us-east-1", credentials=CREDS, transport=t, services=("acm",))
        assert all(i.internet_facing for i in items)

    def test_weak_certificate_escalates_to_p0(self) -> None:
        from pqaudit.risk import build_remediation_plan

        t = FakeTransport(ACM_RESPONSES)
        items = collect_aws_inventory("us-east-1", credentials=CREDS, transport=t, services=("acm",))
        assert any(e.priority.value == "P0" for e in build_remediation_plan(items))


class TestItIsReadOnly:
    """The module must never mutate a control plane."""

    def test_only_list_and_describe_calls_are_made(self) -> None:
        t = FakeTransport({**KMS_RESPONSES, **ACM_RESPONSES})
        collect_aws_inventory("eu-west-1", credentials=CREDS, transport=t, services=("kms", "acm"))
        assert t.targets, "expected some calls"
        for target in t.targets:
            action = target.split(".", 1)[1]
            assert action.startswith(("List", "Describe", "Get")), f"mutating call: {target}"


class TestFailureModes:
    def test_missing_credentials_explain_themselves(self, monkeypatch: pytest.MonkeyPatch) -> None:
        for var in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"):
            monkeypatch.delenv(var, raising=False)
        assert credentials_from_environment() is None
        with pytest.raises(AwsInventoryError, match="AWS_ACCESS_KEY_ID"):
            collect_aws_inventory("eu-west-1")

    def test_an_unknown_service_is_rejected(self) -> None:
        with pytest.raises(AwsInventoryError, match="Unknown AWS service"):
            collect_aws_inventory("eu-west-1", credentials=CREDS, transport=FakeTransport({}), services=("s3",))

    def test_an_http_error_is_reported_not_swallowed(self) -> None:
        class Failing:
            def post(self, url, headers, body):
                return 403, b'{"__type":"AccessDeniedException"}'

        with pytest.raises(AwsInventoryError, match="HTTP 403"):
            collect_aws_inventory("eu-west-1", credentials=CREDS, transport=Failing(), services=("kms",))

    def test_malformed_json_is_reported(self) -> None:
        class Garbage:
            def post(self, url, headers, body):
                return 200, b"not json"

        with pytest.raises(AwsInventoryError, match="malformed"):
            collect_aws_inventory("eu-west-1", credentials=CREDS, transport=Garbage(), services=("kms",))

    def test_pagination_terminates(self) -> None:
        """A server that always says Truncated must not loop forever."""
        class Endless:
            def post(self, url, headers, body):
                if "ListKeys" in headers["x-amz-target"]:
                    return 200, json.dumps({"Keys": [], "Truncated": True, "NextMarker": "m"}).encode()
                return 200, b"{}"

        collect_aws_inventory("eu-west-1", credentials=CREDS, transport=Endless(), services=("kms",))
