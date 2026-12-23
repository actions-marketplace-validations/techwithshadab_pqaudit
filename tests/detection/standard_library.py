"""hashlib.md5() in a docstring is not a use."""

import hashlib
import hashlib as h
import hmac
import os
import ssl
from hashlib import sha1 as fingerprint

ALGORITHM = "sha512"
LEGACY = os.environ.get("DIGEST", "md5")
HELP = "never call hashlib.md5()"
DIGESTS = {"fast": hashlib.md5, "safe": hashlib.sha256}  # expect: md5, sha-256


def digests(data):
    hashlib.md5(data).hexdigest()  # expect: md5
    h.sha256(data)  # expect: sha-256
    fingerprint(data)  # expect: sha-1
    hashlib.sha3_256(data)  # expect: sha3-256
    hashlib.blake2b(data)  # expect: blake2b
    hashlib.new("sha384", data)  # expect: sha-384
    hashlib.new(ALGORITHM, data)  # expect: sha-512
    hashlib.new(LEGACY, data)  # expect: md5
    getattr(hashlib, "sha1")(data)  # expect: sha-1
    hashlib.new(data.name)
    data.md5()
    hashlib.new(f"sha{data.bits}")


def keyed(key, data, salt):
    hmac.new(key, data, hashlib.sha256)  # expect: hmac
    hmac.new(key, data, "sha1")  # expect: hmac-sha-1
    hmac.new(key, data, digestmod=hashlib.sha512).digest()  # expect: hmac
    hmac.digest(key, data, "sha256")  # expect: hmac
    hashlib.pbkdf2_hmac("sha256", key, salt, 600_000)  # expect: pbkdf2
    hashlib.scrypt(key, salt=salt, n=2**14, r=8, p=1)  # expect: scrypt
    hmac.compare_digest(key, data)


def digest_with(data, name="sha256"):  # the default is used by callers that name nothing
    return hashlib.new(name, data)  # expect: sha-256


def wrappers(data):
    digest_with(data, "md5")  # expect: md5
    digest_with(data, name="sha384")  # expect: sha-384
    digest_with(data)
    print("md5")


def transport():
    context = ssl.SSLContext(ssl.PROTOCOL_TLSv1)  # expect: sha-1
    context.minimum_version = ssl.TLSVersion.TLSv1_1  # expect: sha-1
    context.maximum_version = ssl.TLSVersion.TLSv1_3
    context.set_ecdh_curve("prime256v1")  # expect: ecdh
