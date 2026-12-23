"""What to look for in Python: which functions and classes use cryptography.

Keys are the last two parts of the fully resolved name, so `from Crypto.Cipher import AES`
followed by `AES.new(...)` and `Crypto.Cipher.AES.new(...)` are the same entry. Values are
primitives, or `name:N` when argument N (or the keyword after the slash) holds the name.
"""

from __future__ import annotations

__all__ = ["CONSUMES_HASH", "HASH_CALLS", "MODULE_CALLS", "NAMED_CALLS", "PLAIN_CALLS"]

# Calls whose name says which algorithm is used.
PLAIN_CALLS: dict[str, tuple[str, ...]] = {
    # cryptography: ciphers and AEADs
    "algorithms.AES128": ("aes-128",), "algorithms.AES256": ("aes-256",), "algorithms.Camellia": ("camellia-128",),
    "algorithms.ChaCha20": ("chacha20-poly1305",), "algorithms.Blowfish": ("blowfish",), "algorithms.CAST5": ("cast5",),
    "algorithms.SEED": ("seed",), "algorithms.IDEA": ("idea",), "algorithms.SM4": ("sm4",), "algorithms.RC2": ("rc2",),
    "aead.ChaCha20Poly1305": ("chacha20-poly1305",), "ChaCha20Poly1305.generate_key": ("chacha20-poly1305",),
    "fernet.Fernet": ("aes-128",), "Fernet.generate_key": ("aes-128",),
    "cmac.CMAC": ("aes",), "poly1305.Poly1305": ("poly1305",),
    # cryptography: public keys
    "padding.OAEP": ("rsa",), "padding.PSS": ("rsa",), "padding.PKCS1v15": ("rsa",),
    "ec.ECDSA": ("ecdsa",), "ec.ECDH": ("ecdh",), "ec.derive_private_key": ("ecdsa",),
    "dh.generate_parameters": ("dh",), "dh.DHParameterNumbers": ("dh",), "dh.DHPublicNumbers": ("dh",),
    "dsa.generate_private_key": ("dsa",), "dsa.generate_parameters": ("dsa",),
    "Ed25519PrivateKey.from_private_bytes": ("ed25519",), "Ed25519PublicKey.from_public_bytes": ("ed25519",),
    "X25519PrivateKey.from_private_bytes": ("x25519",), "X25519PublicKey.from_public_bytes": ("x25519",),
    "Ed448PrivateKey.generate": ("ed448",), "Ed448PublicKey.from_public_bytes": ("ed448",),
    "X448PrivateKey.generate": ("x448",), "X448PublicKey.from_public_bytes": ("x448",),
    # cryptography and the standard library: key derivation
    "pbkdf2.PBKDF2HMAC": ("pbkdf2",), "hashlib.pbkdf2_hmac": ("pbkdf2",), "scrypt.Scrypt": ("scrypt",),
    "hashlib.scrypt": ("scrypt",), "hkdf.HKDF": ("hkdf",), "hkdf.HKDFExpand": ("hkdf",), "argon2.Argon2id": ("argon2",),
    # PyCryptodome
    "DES.new": ("des",), "ARC2.new": ("rc2",), "Blowfish.new": ("blowfish",), "CAST.new": ("cast5",),
    "ChaCha20.new": ("chacha20-poly1305",), "ChaCha20_Poly1305.new": ("chacha20-poly1305",), "Salsa20.new": ("salsa20",),
    "CMAC.new": ("aes",), "KMAC128.new": ("kmac",), "KMAC256.new": ("kmac",), "Poly1305.new": ("poly1305",),
    "RSA.import_key": ("rsa",), "RSA.importKey": ("rsa",), "RSA.construct": ("rsa",), "PKCS1_OAEP.new": ("rsa",),
    "PKCS1_v1_5.new": ("rsa",), "pkcs1_15.new": ("rsa",), "pss.new": ("rsa",), "DSS.new": ("ecdsa",),
    "eddsa.new": ("ed25519",), "DSA.generate": ("dsa",), "ECC.import_key": ("ecdsa",),
    "KDF.PBKDF2": ("pbkdf2",), "KDF.scrypt": ("scrypt",), "KDF.bcrypt": ("bcrypt",), "KDF.HKDF": ("hkdf",),
    # PyNaCl
    "secret.SecretBox": ("salsa20",), "secret.Aead": ("xchacha20-poly1305",), "public.Box": ("x25519",),
    "public.SealedBox": ("x25519",), "public.PrivateKey": ("x25519",), "signing.SigningKey": ("ed25519",),
    "signing.VerifyKey": ("ed25519",),
    # Password hashing
    "bcrypt.hashpw": ("bcrypt",), "bcrypt.checkpw": ("bcrypt",), "bcrypt.kdf": ("bcrypt",),
    "argon2.PasswordHasher": ("argon2",), "low_level.hash_secret": ("argon2",), "low_level.hash_secret_raw": ("argon2",),
    "bcrypt.hash": ("bcrypt",), "argon2.hash": ("argon2",), "pbkdf2_sha256.hash": ("pbkdf2",),
    "pbkdf2_sha512.hash": ("pbkdf2",), "scrypt.hash": ("scrypt",), "md5_crypt.hash": ("md5",),
    # Other packages
    "RSAAlgorithm.from_jwk": ("rsa",), "ECAlgorithm.from_jwk": ("ecdsa",), "OKPAlgorithm.from_jwk": ("ed25519",),
    "coincurve.PrivateKey": ("secp256k1",), "coincurve.PublicKey": ("secp256k1",),
    "electrum_ecc.ECPrivkey": ("secp256k1",), "electrum_ecc.ECPubkey": ("secp256k1",),
    "rsa.encrypt": ("rsa",), "rsa.decrypt": ("rsa",), "rsa.verify": ("rsa",), "Ed25519Key.generate": ("ed25519",),
    "x25519.X25519PrivateKey": ("x25519",),
}  # fmt: skip

# Hash objects. Reported on their own unless they are a parameter of something that contains them.
HASH_CALLS: dict[str, str] = {
    **{f"hashes.{n}": p for n, p in {
        "SHA224": "sha-224", "SHA256": "sha-256", "SHA384": "sha-384", "SHA512": "sha-512", "SHA512_224": "sha-224",
        "SHA512_256": "sha-512/256", "SHA3_224": "sha3-224", "SHA3_256": "sha3-256", "SHA3_384": "sha3-384",
        "SHA3_512": "sha3-512", "SHAKE128": "shake128", "SHAKE256": "shake256", "BLAKE2b": "blake2b", "BLAKE2s": "blake2s",
        "SM3": "sm3",
    }.items()},
    **{f"{n}.new": p for n, p in {
        "MD2": "md2", "MD4": "md4", "MD5": "md5", "SHA": "sha-1", "SHA1": "sha-1", "SHA224": "sha-224", "SHA256": "sha-256",
        "SHA384": "sha-384", "SHA512": "sha-512", "SHA3_224": "sha3-224", "SHA3_256": "sha3-256", "SHA3_384": "sha3-384",
        "SHA3_512": "sha3-512", "SHAKE128": "shake128", "SHAKE256": "shake256", "BLAKE2b": "blake2b", "BLAKE2s": "blake2s",
        "RIPEMD160": "ripemd-160", "RIPEMD": "ripemd-160",
    }.items()},
    **{f"hashlib.{n}": p for n, p in {
        "sha224": "sha-224", "sha256": "sha-256", "sha384": "sha-384", "sha512": "sha-512", "sha3_224": "sha3-224",
        "sha3_256": "sha3-256", "sha3_384": "sha3-384", "sha3_512": "sha3-512", "shake_128": "shake128",
        "shake_256": "shake256", "blake2b": "blake2b", "blake2s": "blake2s",
    }.items()},
    "blake3.blake3": "blake3", "hash.sha256": "sha-256", "hash.sha512": "sha-512",
}  # fmt: skip

# Calls that take the algorithm's name: position, keyword.
NAMED_CALLS: dict[str, tuple[int, str]] = {
    "hashlib.file_digest": (1, "digest"),
    "oqs.KeyEncapsulation": (0, "alg_name"),
    "oqs.Signature": (0, "alg_name"),
}

# Calls that are only recognisable by the module they come from.
MODULE_CALLS: tuple[tuple[str, tuple[str, ...], str], ...] = (
    ("nacl.public", ("PrivateKey.generate",), "x25519"),
    ("nacl.signing", ("SigningKey.generate",), "ed25519"),
    ("paramiko", ("RSAKey.generate",), "rsa"),
    ("paramiko", ("ECDSAKey.generate",), "ecdsa"),
    ("paramiko", ("DSSKey.generate",), "dsa"),
)

# A hash named inside one of these is part of it.
CONSUMES_HASH = frozenset(
    "padding.OAEP padding.PSS pbkdf2.PBKDF2HMAC hashlib.pbkdf2_hmac hkdf.HKDF hkdf.HKDFExpand scrypt.Scrypt "
    "KDF.PBKDF2 KDF.HKDF PKCS1_OAEP.new hmac.new hmac.digest hmac.HMAC HMAC.new".split()
)
