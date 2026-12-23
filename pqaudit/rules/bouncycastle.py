"""Bouncy Castle, for Java and .NET, names an algorithm in every class."""

from __future__ import annotations

from .core import fixed, Language, Rule, with_hash

_BC_CIPHERS = {
    "AES": "aes", "AESFast": "aes", "AESLight": "aes", "Rijndael": "aes", "DES": "des", "DESede": "3des", "RC2": "rc2",
    "RC4": "rc4", "Blowfish": "blowfish", "CAST5": "cast5", "IDEA": "idea", "SEED": "seed", "Twofish": "twofish",
    "Serpent": "serpent", "Camellia": "camellia-128", "ARIA": "aria-128", "SM4": "sm4", "ChaCha": "chacha20-poly1305",
    "ChaCha7539": "chacha20-poly1305", "Salsa20": "salsa20", "XSalsa20": "salsa20", "RSA": "rsa", "RSABlinded": "rsa",
    "SM2": "sm2", "ElGamal": "elgamal", "IES": "ecies",
}  # fmt: skip
_BC_DIGESTS = {
    "MD2": "md2", "MD4": "md4", "MD5": "md5", "SHA1": "sha-1", "SHA224": "sha-224", "SHA256": "sha-256",
    "SHA384": "sha-384", "SHA512": "sha-512", "SHA512t": "sha-512/256", "RIPEMD160": "ripemd-160", "SM3": "sm3",
    "Blake2b": "blake2b", "Blake2s": "blake2s", "Blake3": "blake3", "SHA3": "sha3-256", "SHAKE": "shake256",
}  # fmt: skip
_BC_KEYS = {
    "RSA": "rsa", "EC": "ecdsa", "ECDSA": "ecdsa", "DSA": "dsa", "DH": "dh", "DHBasic": "dh", "Ed25519": "ed25519",
    "Ed448": "ed448", "X25519": "x25519", "X448": "x448", "MLKEM": "ml-kem", "MLDSA": "ml-dsa", "HashMLDSA": "ml-dsa",
    "SLHDSA": "slh-dsa", "HashSLHDSA": "slh-dsa", "Kyber": "kyber", "Dilithium": "dilithium", "Falcon": "fn-dsa",
    "SPHINCSPlus": "sphincs+", "HQC": "hqc", "Frodo": "frodokem", "CMCE": "classic-mceliece", "LMS": "lms", "HSS": "lms",
    "XMSS": "xmss", "XMSSMT": "xmss", "SM2": "sm2", "ElGamal": "elgamal", "ECDH": "ecdh", "ECDHC": "ecdh", "ECMQV": "mqv",
    "PSS": "rsa",
}  # fmt: skip


def add_bouncy_castle(language: Language) -> None:
    keys = "|".join(sorted(_BC_KEYS, key=len, reverse=True))
    language.match(
        rf"({'|'.join(sorted(_BC_CIPHERS, key=len, reverse=True))})Engine",
        lambda m: Rule(fixed(_BC_CIPHERS[m[1]]), before=None),
    )
    language.match(
        rf"({'|'.join(sorted(_BC_CIPHERS, key=len, reverse=True))})Engine",
        lambda m: Rule(fixed(_BC_CIPHERS[m[1]]), before=frozenset({"newInstance", "NewInstance"})),
    )
    language.match(
        rf"({'|'.join(sorted(_BC_DIGESTS, key=len, reverse=True))})(?:_256|_512)?Digest",
        lambda m: Rule(fixed(_BC_DIGESTS[m[1]]), parameter_only=True),
    )
    language.match(
        rf"({'|'.join(sorted(_BC_DIGESTS, key=len, reverse=True))})(?:_256|_512)?Digest",
        lambda m: Rule(
            fixed(_BC_DIGESTS[m[1]]), before=frozenset({"newInstance", "NewInstance"}), parameter_only=True
        ),
    )
    language.match(
        rf"({keys})(?:KeyPairGenerator|KeyPairGeneratorSpi|Signer|Agreement|BasicAgreement|KEMGenerator|KEMExtractor|Generator|Extractor|phSigner|ctxSigner)",
        lambda m: Rule(fixed(_BC_KEYS[m[1]])),
    )
    language.add("HMac", with_hash("hmac"))
    language.add("CMac CMacWithIV GMac", fixed("aes"))
    language.add("PKCS5S2ParametersGenerator Pkcs5S2ParametersGenerator", with_hash("pbkdf2", weak=False))
    language.add("HKDFBytesGenerator HkdfBytesGenerator", with_hash("hkdf", weak=False))
    language.add("Argon2BytesGenerator", fixed("argon2"))
    language.add("generate Generate", fixed("scrypt"), after="SCrypt")
    language.add("generate Generate", fixed("bcrypt"), after="BCrypt OpenBSDBCrypt")
    language.add("ChaCha20Poly1305", fixed("chacha20-poly1305"))
