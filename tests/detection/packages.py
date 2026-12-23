import os

import hashlib

import bcrypt
import jwt
import oqs
from Crypto.Cipher import AES as Cipher, DES3, PKCS1_OAEP
from Crypto.Hash import SHA1, SHA256
from Crypto.PublicKey import ECC, RSA
from Crypto.Signature import pkcs1_15
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes, hmac
from cryptography.hazmat.primitives.asymmetric import dh, ec, ed25519, mldsa, mlkem, padding, rsa, x25519
from cryptography.hazmat.primitives.ciphers import Cipher as Wrapper, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from nacl.public import Box, PrivateKey
from nacl.signing import SigningKey

KEM = "ML-KEM-768"


def ciphers(key, iv, data):
    Wrapper(algorithms.AES(key), modes.GCM(iv))  # expect: aes
    Wrapper(algorithms.AES(os.urandom(32)), modes.CBC(iv))  # expect: aes-256
    Wrapper(algorithms.TripleDES(key), modes.CBC(iv))  # expect: 3des
    AESGCM(AESGCM.generate_key(bit_length=128))  # expect: aes-128
    ChaCha20Poly1305(key)  # expect: chacha20-poly1305
    Fernet(key)  # expect: aes-128
    Cipher.new(key, Cipher.MODE_GCM)  # expect: aes
    DES3.new(key, DES3.MODE_CBC)  # expect: 3des
    PKCS1_OAEP.new(key)  # expect: rsa


def digests(key):
    hashes.Hash(hashes.SHA256())  # expect: sha-256
    hashes.Hash(hashes.MD5())  # expect: md5
    SHA256.new(b"data")  # expect: sha-256
    hmac.HMAC(key, hashes.SHA256())  # expect: hmac
    PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=b"", iterations=600_000)  # expect: pbkdf2
    HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"")  # expect: hkdf


def keys():
    rsa.generate_private_key(public_exponent=65537, key_size=2048)  # expect: rsa
    ec.generate_private_key(ec.SECP256R1())  # expect: ecdsa
    ec.generate_private_key(ec.SECP256K1())  # expect: secp256k1
    ed25519.Ed25519PrivateKey.generate()  # expect: ed25519
    x25519.X25519PrivateKey.generate()  # expect: x25519
    dh.generate_parameters(generator=2, key_size=2048)  # expect: dh
    mlkem.MLKEM768PrivateKey.generate()  # expect: ml-kem-768
    mldsa.MLDSA65PrivateKey.generate()  # expect: ml-dsa-65
    RSA.generate(3072)  # expect: rsa
    ECC.generate(curve="P-256")  # expect: ecdsa
    PrivateKey.generate()  # expect: x25519
    SigningKey.generate()  # expect: ed25519


def signatures(key, data, digest):
    key.sign(data, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32), hashes.SHA256())  # expect: rsa
    key.sign(data, padding.PKCS1v15(), hashes.SHA1())  # expect: rsa, sha-1
    key.sign(data, ec.ECDSA(hashes.SHA256()))  # expect: ecdsa
    key.exchange(ec.ECDH(), data)  # expect: ecdh
    pkcs1_15.new(key).sign(SHA1.new(data))  # expect: rsa, sha-1


def others(payload, key, data):
    jwt.encode(payload, key, algorithm="RS256")  # expect: rsa
    jwt.encode(payload, key, algorithm="HS256")  # expect: hmac
    jwt.decode(payload, key, algorithms=["ES256"])  # expect: ecdsa
    bcrypt.hashpw(data, bcrypt.gensalt())  # expect: bcrypt
    oqs.KeyEncapsulation(KEM)  # expect: ml-kem-768
    oqs.Signature("ML-DSA-65")  # expect: ml-dsa-65
    Box(key, data)  # expect: x25519
    payload.encode("RS256")


CIPHERS = {
    "aes256-ctr": {"class": algorithms.AES, "mode": modes.CTR},  # expect: aes
    "3des-cbc": {"class": algorithms.TripleDES, "mode": modes.CBC},  # expect: 3des
}
DEFAULT_HASH = hashes.SHA256  # expect: sha-256


def certificates(builder, key, value):
    builder.sign(private_key=key, algorithm=hashes.SHA256())  # expect: sha-256
    if isinstance(value, hashes.SHA1):
        return value
    ec.generate_private_key(value)  # expect: ecdsa


def not_the_library(token):
    text = token.serialize()
    return text.encode("utf-8")


def certificates_with_pyopenssl(certificate, bits):
    from OpenSSL import crypto

    key = crypto.PKey()
    key.generate_key(crypto.TYPE_RSA, bits)  # expect: rsa
    certificate.sign(key, "sha1")  # expect: sha-1


def only_asked(kex, digest, settings):
    if kex == "curve25519-sha256" or digest is hashes.SHA1:
        return None
    return hashlib.new(settings.HASH_SHA512)  # expect: sha-512


def passwords(password, settings):
    from werkzeug.security import generate_password_hash

    generate_password_hash(password)  # expect: scrypt
    generate_password_hash(password, method=settings.get("METHOD", "pbkdf2:sha256"))  # expect: pbkdf2
