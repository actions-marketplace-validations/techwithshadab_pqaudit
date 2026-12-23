"""C, C++ and Objective-C: OpenSSL and its forks, libsodium, liboqs, Mbed TLS, wolfSSL and others."""

from __future__ import annotations

import re

from ..algnames import curve_primitive, parse_algorithm
from ..apiscan import Hit
from .core import (
    aes_key,
    argument,
    assigned,
    BLOCK,
    CHARACTER,
    DIGESTS,
    DOUBLE,
    either,
    fixed,
    groups_in,
    JAVA_LIKE,
    key_size,
    Language,
    name_is,
    named,
    named_curve,
    Rule,
    sized,
    suites_in,
    tokens,
    with_hash,
)

C = Language(
    "C/C++",
    tokens(rf"//[^\n]*|{BLOCK}", rf"{DOUBLE}|{CHARACTER}"),
    # `const char *alg = "AES-256-GCM";` and `#define ALG "AES-256-GCM"` both name a string.
    (assigned(";"), assigned(r"\n", sign=r"(?<=[ \t])(?=[\"])")),
    (JAVA_LIKE,),
    declares=True,
    arrow_member=True,
)

_C_EVP = re.compile(
    r"EVP_(?:aes|des|rc2|rc4|bf|cast5|idea|seed|camellia|aria|sm4|chacha20|md2|md4|md5|sha|sm3|shake|blake2|ripemd|aead)\w*"
)


def _evp(match: re.Match[str]) -> Rule | None:
    """`EVP_aes_256_gcm()`: OpenSSL's older getters, and BoringSSL's `EVP_aead_*`."""
    name = match[0][4:].removeprefix("aead_")
    name = re.sub(r"_(?:tls\d*|randnonce|sha\d+_tls\w*|implicit_iv)$|_tls\d*(?:_implicit_iv)?$", "", name)
    name = re.sub(r"_ctr_hmac_sha256$|_siv$", "", name) if name.startswith("aes") else name
    primitives = parse_algorithm(name) or (("md5", "sha-1") if name == "md5_sha1" else ())
    if name in ("des_ede", "des_ede_cbc", "des_ede_ecb", "desx_cbc"):
        primitives = ("3des",)
    if not primitives:
        return None
    return Rule(fixed(*primitives), called=False, parameter_only=primitives[0] in DIGESTS)


C.match(_C_EVP.pattern, _evp)
C.add("EVP_get_cipherbyname EVP_get_digestbyname EVP_get_cipherbyobj", named(0))
C.add(
    "EVP_CIPHER_fetch EVP_MD_fetch EVP_MAC_fetch EVP_KDF_fetch EVP_KEM_fetch EVP_SIGNATURE_fetch"
    " EVP_KEYEXCH_fetch EVP_ASYM_CIPHER_fetch EVP_KEYMGMT_fetch",
    named(1),
)
C.add("EVP_PKEY_CTX_new_from_name EVP_PKEY_new_raw_private_key_ex EVP_PKEY_new_raw_public_key_ex", named(1))
C.add(
    "EVP_PKEY_Q_keygen",
    lambda call: [
        (
            Hit(curve_primitive(call.strings(3)[0][0], "ecdsa") or h.primitive, h.note, h.at)
            if h.primitive == "ecdsa" and call.strings(3)
            else (
                Hit(
                    key_size(h.primitive, call.number(3)).primitive,
                    key_size(h.primitive, call.number(3)).note or h.note,
                    h.at,
                )
            )
        )
        for h in named(2)(call)
    ],
)
C.add("EVP_Q_digest EVP_Q_mac", named(1))
C.add("EVP_RSA_gen", sized("rsa", 0))
C.add("EVP_EC_gen", either(named_curve(0, "ecdsa"), fixed("ecdsa")))
_C_PKEY = {
    "RSA": "rsa", "RSA_PSS": "rsa", "EC": "ecdsa", "DSA": "dsa", "DH": "dh", "DHX": "dh", "X25519": "x25519", "X448": "x448",
    "ED25519": "ed25519", "ED448": "ed448", "HMAC": "hmac", "CMAC": "aes", "HKDF": "hkdf", "SCRYPT": "scrypt", "SM2": "sm2",
    "POLY1305": "poly1305", "ML_KEM_512": "ml-kem-512", "ML_KEM_768": "ml-kem-768", "ML_KEM_1024": "ml-kem-1024",
    "ML_DSA_44": "ml-dsa-44", "ML_DSA_65": "ml-dsa-65", "ML_DSA_87": "ml-dsa-87", "KEM": "ml-kem", "PQDSA": "ml-dsa",
}  # fmt: skip
C.add(
    "EVP_PKEY_CTX_new_id EVP_PKEY_new_raw_private_key EVP_PKEY_new_raw_public_key EVP_PKEY_new_mac_key"
    " EVP_PKEY_keygen_init_id",
    lambda call: [
        Hit(_C_PKEY[m[1]]) for m in [re.match(r"EVP_PKEY_(\w+)", call.text(0))] if m and m[1] in _C_PKEY
    ],
)
C.add("RSA_generate_key", sized("rsa", 0))
C.add("RSA_generate_key_ex RSA_generate_multi_prime_key", sized("rsa", 1))
C.add(
    "RSA_public_encrypt RSA_private_decrypt RSA_private_encrypt RSA_public_decrypt RSA_sign RSA_verify"
    " RSA_sign_pss_mgf1 RSA_encrypt RSA_decrypt RSA_new",
    lambda call: [] if call.name == "RSA_new" else with_hash("rsa")(call),
)
C.add(
    "EC_KEY_new_by_curve_name EC_KEY_new_by_curve_name_ex EC_GROUP_new_by_curve_name",
    lambda call: [Hit(curve_primitive(re.sub(r"^NID_(?:X9_62_)?", "", call.text(-1)), "ecdsa") or "ecdsa")],
)
C.add(
    "EC_KEY_generate_key ECDSA_sign ECDSA_do_sign ECDSA_verify ECDSA_do_verify ECDSA_SIG_new_from"
    " ECDSA_sign_ex",
    fixed("ecdsa"),
)
C.add("ECDH_compute_key ECDH_compute_key_fips", fixed("ecdh"))
C.add(
    "DH_generate_parameters_ex DH_generate_parameters DH_generate_key DH_compute_key DH_get_2048_256"
    " DH_new_by_nid",
    fixed("dh"),
)
C.add(
    "DSA_generate_parameters_ex DSA_generate_parameters DSA_generate_key DSA_sign DSA_verify DSA_do_sign"
    " DSA_do_verify",
    fixed("dsa"),
)
C.add("AES_set_encrypt_key AES_set_decrypt_key", aes_key(1))
C.add(
    "AES_encrypt AES_decrypt AES_cbc_encrypt AES_ecb_encrypt AES_ctr128_encrypt AES_cfb128_encrypt"
    " AES_ofb128_encrypt AES_wrap_key AES_unwrap_key AES_ige_encrypt",
    fixed("aes"),
)
C.add(
    "DES_set_key DES_set_key_checked DES_set_key_unchecked DES_ecb_encrypt DES_cbc_encrypt DES_ncbc_encrypt"
    " DES_cfb_encrypt DES_ofb_encrypt DES_pcbc_encrypt DES_encrypt1 DES_key_sched",
    fixed("des"),
)
C.add(
    "DES_ecb3_encrypt DES_ede3_cbc_encrypt DES_ede3_cfb64_encrypt DES_ede3_ofb64_encrypt DES_ede2_cbc_encrypt"
    " DES_encrypt3",
    fixed("3des"),
)
C.add("RC4 RC4_set_key", fixed("rc4"))
C.add("RC2_set_key RC2_cbc_encrypt RC2_ecb_encrypt", fixed("rc2"))
C.add("BF_set_key BF_cbc_encrypt BF_ecb_encrypt", fixed("blowfish"))
C.add("CAST_set_key CAST_cbc_encrypt", fixed("cast5"))
C.add("IDEA_set_encrypt_key IDEA_cbc_encrypt", fixed("idea"))
C.add("SEED_set_key SEED_cbc_encrypt", fixed("seed"))
C.add("Camellia_set_key", sized("camellia-128", 1))
C.match(
    r"(MD2|MD4|MD5|SHA1?|SHA224|SHA256|SHA384|SHA512|RIPEMD160|BLAKE2B256)(?:_Init(?:_ex)?|Init|Data|File)?",
    lambda m: Rule(fixed(*parse_algorithm({"BLAKE2B256": "blake2b"}.get(m[1], m[1]))), parameter_only=True),
)
C.add("HMAC HMAC_Init HMAC_Init_ex", with_hash("hmac"))
C.add("CMAC_Init AES_CMAC", fixed("aes"))
C.add("PKCS5_PBKDF2_HMAC PKCS5_PBKDF2_HMAC_SHA1", with_hash("pbkdf2", weak=False))
C.add("HKDF HKDF_extract HKDF_expand EVP_PKEY_CTX_set_hkdf_md", with_hash("hkdf", weak=False))
C.add("EVP_PBE_scrypt EVP_PBE_scrypt_ex", fixed("scrypt"))
C.add(
    "SSL_CTX_set1_groups_list SSL_set1_groups_list SSL_CTX_set1_curves_list SSL_set1_curves_list",
    argument(1, groups_in),
)
C.add(
    "SSL_CTX_set_min_proto_version SSL_set_min_proto_version",
    lambda call: (
        [Hit("sha-1", "legacy TLS version")]
        if re.fullmatch(r"(?:TLS1|TLS1_1|SSL3)_VERSION", call.text(1))
        else []
    ),
)
C.add(
    "TLSv1_method TLSv1_1_method SSLv3_method TLSv1_client_method TLSv1_server_method TLSv1_1_client_method"
    " SSLv3_client_method SSLv2_method",
    fixed("sha-1", note="legacy TLS version"),
)
# BoringSSL and AWS-LC.
C.match(
    r"(ED25519|X25519)_(?:sign|verify|keypair|keypair_from_seed|public_from_private)|X25519",
    lambda m: Rule(fixed((m[1] or "x25519").lower())),
)
C.match(
    r"MLKEM(512|768|1024)_(?:generate_key|encap|decap|public_from_private|private_key_from_seed|parse_public_key|parse_private_key)\w*",
    lambda m: Rule(fixed(f"ml-kem-{m[1]}")),
)
C.match(
    r"MLDSA(44|65|87)_(?:generate_key|sign|verify|public_from_private|private_key_from_seed|parse_public_key|prehash_\w+)\w*",
    lambda m: Rule(fixed(f"ml-dsa-{m[1]}")),
)
C.match(
    r"SLHDSA_\w+_(?:generate_key|sign|verify|prehash_sign|prehash_verify|public_from_private)\w*",
    lambda m: Rule(fixed("slh-dsa")),
)
C.match(r"KYBER_(?:generate_key|encap|decap)", lambda m: Rule(fixed("kyber")))
# liboqs.
C.match(
    r"OQS_(?:KEM|SIG)_alg_(\w+)",
    name_is(lambda name: parse_algorithm(re.sub(r"_(?:ipd|cross_\w+)$", "", name)), 1),
)
C.match(
    r"OQS_(?:KEM|SIG)_(?!alg_|new|free|supported|keypair|encaps|decaps|sign|verify)(\w+?)_(?:keypair|encaps|decaps|sign|verify|new)",
    lambda m: Rule(fixed(*parse_algorithm(m[1]))) if parse_algorithm(m[1]) else None,
)
C.add("OQS_KEM_new OQS_SIG_new", named(0))
# libsodium and NaCl.
_SODIUM_FACTS = re.compile(r"\w*(?:BYTES|bytes|_is_available|_primitive|_(?:MEM|OPS)LIMIT\w*|_ALG_\w+)")
for _pattern, _primitive in (
    (
        r"crypto_(?:box|kx|scalarmult|scalarmult_curve25519)(?:_(?:keypair|seed_keypair|easy|open_easy|detached|open_detached|seal|seal_open|beforenm|afternm|easy_afternm|open|base|client_session_keys|server_session_keys|curve25519\w*))?",
        "x25519",
    ),
    (
        r"crypto_sign(?:_(?:keypair|seed_keypair|detached|verify_detached|open|init|update|final_create|final_verify|ed25519\w*))?",
        "ed25519",
    ),
    (
        r"crypto_secretbox(?:_(?:easy|open_easy|detached|open_detached|open|keygen|xsalsa20poly1305\w*))?",
        "salsa20",
    ),
    (r"crypto_aead_xchacha20poly1305_\w+|crypto_secretstream_xchacha20poly1305_\w+", "xchacha20-poly1305"),
    (r"crypto_aead_chacha20poly1305_\w+|crypto_stream_chacha20\w*", "chacha20-poly1305"),
    (r"crypto_aead_aes256gcm_\w+", "aes-256"),
    (r"crypto_pwhash(?:_str(?:_verify|_alg)?)?|crypto_pwhash_argon2\w*", "argon2"),
    (r"crypto_pwhash_scryptsalsa208sha256\w*", "scrypt"),
    (r"crypto_generichash(?:_(?:init|blake2b(?:_init)?))?", "blake2b"),
    (r"crypto_hash_sha256(?:_init)?", "sha-256"),
    (r"crypto_hash_sha512(?:_init)?|crypto_hash", "sha-512"),
    (r"crypto_auth(?:_(?:verify|hmacsha\w+))?", "hmac"),
    (r"crypto_kdf_hkdf_\w+", "hkdf"),
    (r"crypto_kem_mlkem768_\w+", "ml-kem-768"),
    (r"crypto_kem_mlkem1024_\w+", "ml-kem-1024"),
    (r"crypto_kem_sntrup761_\w+", "sntrup761x25519-sha512"),
    (r"crypto_sign_mldsa44(?!_ed25519)\w*", "ml-dsa-44"),
    (r"crypto_sign_mldsa65\w*", "ml-dsa-65"),
    (r"crypto_sign_mldsa87\w*", "ml-dsa-87"),
    (r"crypto_kem_xwing_\w+", "x-wing"),
):
    C.match(
        _pattern,
        lambda m, primitive=_primitive: None if _SODIUM_FACTS.fullmatch(m[0]) else Rule(fixed(primitive)),
    )
# Mbed TLS and PSA.
for _pattern, _primitive in (
    (r"mbedtls_rsa_(?:gen_key|pkcs1_\w+|rsassa_\w+|rsaes_\w+|public|private)", "rsa"),
    (r"mbedtls_ecdsa_(?:sign|verify|genkey|write_signature|read_signature|sign_det\w*)\w*", "ecdsa"),
    (r"mbedtls_ecdh_(?:gen_public|compute_shared|make_params|calc_secret|setup|make_public)\w*", "ecdh"),
    (r"mbedtls_dhm_(?:make_params|make_public|calc_secret|set_group)", "dh"),
    (r"mbedtls_des3_(?:set[23]key_enc|set[23]key_dec|crypt_\w+)", "3des"),
    (r"mbedtls_des_(?:setkey_enc|setkey_dec|crypt_\w+)", "des"),
    (
        r"mbedtls_chachapoly_(?:setkey|encrypt_and_tag|auth_decrypt)|mbedtls_chacha20_(?:setkey|crypt)",
        "chacha20-poly1305",
    ),
    (r"mbedtls_arc4_(?:setup|crypt)", "rc4"),
):
    C.match(_pattern, lambda m, primitive=_primitive: Rule(fixed(primitive)))
C.match(
    r"mbedtls_(md2|md4|md5|sha1|ripemd160)(?:_(?:ret|starts)(?:_ret)?)?",
    lambda m: Rule(fixed(*parse_algorithm(m[1]))),
)
C.match(
    r"mbedtls_sha(256|512|3)(?:_(?:ret|starts)(?:_ret)?)?",
    lambda m: Rule(fixed("sha3-256" if m[1] == "3" else f"sha-{m[1]}")),
)
C.add("mbedtls_aes_setkey_enc mbedtls_aes_setkey_dec mbedtls_aes_xts_setkey_enc", aes_key(2))
C.add(
    "mbedtls_aes_crypt_ecb mbedtls_aes_crypt_cbc mbedtls_aes_crypt_ctr mbedtls_aes_crypt_xts"
    " mbedtls_aes_crypt_cfb128",
    fixed("aes"),
)
C.add(
    "mbedtls_gcm_setkey mbedtls_ccm_setkey",
    lambda call: (
        [key_size("aes", call.number(3))]
        if "AES" in call.text(1)
        else [Hit(p) for p in parse_algorithm(call.text(1).replace("MBEDTLS_CIPHER_ID_", ""))]
    ),
)
C.match(
    r"MBEDTLS_CIPHER_((?:AES|DES|CAMELLIA|ARIA|CHACHA20|ARC4)_\w+|CHACHA20|ARC4_128)",
    name_is(parse_algorithm, 1),
)
C.match(
    r"MBEDTLS_MD_(MD5|SHA1|SHA224|SHA256|SHA384|SHA512|RIPEMD160)",
    lambda m: Rule(fixed(*parse_algorithm(m[1])), called=False, parameter_only=True),
)
C.add("mbedtls_md_hmac mbedtls_md_hmac_starts", with_hash("hmac"))
C.add("mbedtls_pkcs5_pbkdf2_hmac mbedtls_pkcs5_pbkdf2_hmac_ext", with_hash("pbkdf2", weak=False))
C.add("mbedtls_hkdf", with_hash("hkdf", weak=False))
C.match(
    r"PSA_KEY_TYPE_(AES|DES|CHACHA20|RSA_KEY_PAIR|RSA_PUBLIC_KEY|HMAC|ARC4|CAMELLIA)|PSA_ALG_(RSA_\w+|ECDSA|ECDH|HMAC|SHA_\w+|MD5|FFDH|ED25519PH|HKDF)",
    lambda m: (
        Rule(
            fixed(
                *parse_algorithm(
                    (m[1] or m[2]).split("_")[0] if (m[1] or m[2]).startswith("RSA") else (m[1] or m[2])
                )
            ),
            called=False,
            parameter_only=bool(m[2]) and m[2].startswith(("SHA", "MD5")),
        )
        if parse_algorithm(
            (m[1] or m[2]).split("_")[0] if (m[1] or m[2]).startswith("RSA") else (m[1] or m[2])
        )
        else None
    ),
)
# wolfSSL.
for _pattern, _primitive in (
    (r"wc_Aes\w*(?:SetKey|Encrypt|Decrypt)\w*", "aes"),
    (r"wc_Des3_\w+", "3des"),
    (r"wc_Des_\w+", "des"),
    (r"wc_Arc4SetKey|wc_Arc4Process", "rc4"),
    (r"wc_Rsa(?:PublicEncrypt|PrivateDecrypt|SSL_|PSS_)\w*", "rsa"),
    (r"wc_ecc_(?:make_key|sign_hash|verify_hash)\w*", "ecdsa"),
    (r"wc_ecc_shared_secret\w*", "ecdh"),
    (r"wc_curve25519_(?:make_key|shared_secret)\w*", "x25519"),
    (r"wc_ed25519_(?:make_key|sign_msg|verify_msg)\w*", "ed25519"),
    (r"wc_(?:MlKemKey|KyberKey)_(?:MakeKey|Encapsulate|Decapsulate|Init|New)\w*", "ml-kem"),
    (r"wc_(?:MlDsaKey|dilithium)_(?:make_key|sign|verify|init|MakeKey|Sign|Verify|Init)\w*", "ml-dsa"),
    (r"wc_ChaCha20Poly1305_\w+", "chacha20-poly1305"),
    (r"wc_Dh(?:GenerateKeyPair|Agree)\w*", "dh"),
    (r"wc_Hmac(?:SetKey|Init)", "hmac"),
    (r"wc_PBKDF2\w*", "pbkdf2"),
    (r"wc_HKDF\w*", "hkdf"),
):
    C.match(_pattern, lambda m, primitive=_primitive: Rule(fixed(primitive)))
C.add("wc_MakeRsaKey", sized("rsa", 1))
C.match(
    r"wc_(?:Init(?=\w+$)(?!\w+(?:Update|Final))|(?=\w+Hash$))(Md5|Sha|Sha224|Sha256|Sha384|Sha512|Sha3_\d{3})(?:Hash|_ex)?",
    lambda m: Rule(fixed(*parse_algorithm(m[1]))),
)
# GnuTLS, libgcrypt, Nettle.
C.match(r"(?:GNUTLS_CIPHER|GCRY_CIPHER)_(\w+)", name_is(parse_algorithm, 1))
C.match(r"(?:GNUTLS_DIG|GCRY_MD)_(\w+)", name_is(parse_algorithm, 1))
C.match(r"GNUTLS_PK_(\w+)", name_is(lambda name: parse_algorithm(name.replace("EDDSA_", "")), 1))
C.match(
    r"GCRY_PK_(RSA|DSA|ELG|ECC|ECDSA|ECDH)",
    lambda m: Rule(fixed({"ELG": "elgamal", "ECC": "ecdsa"}.get(m[1], m[1].lower())), called=False),
)
C.match(
    r"(md4|md5|sha1|sha224|sha256|sha384|sha512|sha3_(?:224|256|384|512)|ripemd160|blowfish|des3?|cast128"
    r"|arcfour|serpent|twofish)_(?:init|update|digest|set_key)",
    lambda m: Rule(fixed(*parse_algorithm(m[1])), called=True) if parse_algorithm(m[1]) else None,
)
C.match(
    r"aes(128|192|256)_(?:set_encrypt_key|set_decrypt_key|encrypt|decrypt)|gcm_aes(128|192|256)_\w+",
    lambda m: Rule(fixed(f"aes-{m[1] or m[2]}")),
)
# Apple CommonCrypto and Security, and Windows CNG and CryptoAPI.
C.match(
    r"CC_(MD2|MD4|MD5|SHA1|SHA224|SHA256|SHA384|SHA512)(?:_Init)?",
    lambda m: Rule(fixed(*parse_algorithm(m[1]))),
)
C.match(
    r"kCCAlgorithm(AES128|AES|DES|3DES|RC4|RC2|Blowfish|CAST)",
    lambda m: Rule(fixed("aes" if m[1].startswith("AES") else parse_algorithm(m[1])[0]), called=False),
)
C.add("CCHmac CCHmacInit", with_hash("hmac"))
C.add("CCKeyDerivationPBKDF", fixed("pbkdf2"))
C.match(
    r"kSecAttrKeyType(RSA|EC|ECSECPrimeRandom)",
    lambda m: Rule(fixed("rsa" if m[1] == "RSA" else "ecdsa"), called=False),
)
C.match(
    r"BCRYPT_(\w+?)_ALGORITHM",
    name_is(
        lambda name: {
            "ECDSA_P256": ("ecdsa",),
            "ECDSA_P384": ("ecdsa",),
            "ECDSA_P521": ("ecdsa",),
            "ECDH_P256": ("ecdh",),
            "ECDH_P384": ("ecdh",),
            "ECDH_P521": ("ecdh",),
            "3DES_112": ("3des",),
            "RSA_SIGN": ("rsa",),
        }.get(name)
        or parse_algorithm(name),
        1,
    ),
)
C.match(
    r"CALG_(MD2|MD4|MD5|SHA1?|SHA_(?:256|384|512)|DES|3DES|3DES_112|RC2|RC4|AES|AES_128|AES_192|AES_256|RSA_SIGN|RSA_KEYX|DH_EPHEM|HMAC|ECDSA|ECDH)",
    name_is(
        lambda name: {
            "RSA_SIGN": ("rsa",),
            "RSA_KEYX": ("rsa",),
            "DH_EPHEM": ("dh",),
            "3DES_112": ("3des",),
        }.get(name)
        or parse_algorithm(name),
        1,
    ),
)
# Crypto++ and Botan name the algorithm in a type or a string.
C.add(
    "Encryption Decryption",
    lambda call: [Hit(p) for part in call.parts for p in parse_algorithm(part)][:1],
    after="CryptoPP",
)
C.add(
    "create create_or_throw",
    named(0),
    after="Cipher_Mode AEAD_Mode BlockCipher HashFunction MessageAuthenticationCode StreamCipher PBKDF KDF",
)
C.add("RSA_PrivateKey", sized("rsa", 1), after="Botan")
C.add("ML_KEM_PrivateKey", fixed("ml-kem"), after="Botan")
C.add("ML_DSA_PrivateKey", fixed("ml-dsa"), after="Botan")
C.add("ECDSA_PrivateKey", fixed("ecdsa"), after="Botan")
# Bitcoin Core's own classes.
C.match(
    r"C(SHA1|SHA256|SHA512|RIPEMD160|HMAC_SHA256|HMAC_SHA512)", lambda m: Rule(fixed(*parse_algorithm(m[1])))
)
# libsecp256k1.
C.match(
    r"secp256k1_(?:context_create|ecdsa_sign|ecdsa_verify|ec_pubkey_create|ec_seckey_verify|ecdsa_recover|ecdh|ellswift_xdh|keypair_create)",
    lambda m: Rule(fixed("secp256k1")),
)
C.match(r"secp256k1_schnorrsig_(?:sign|verify)\w*", lambda m: Rule(fixed("schnorr")))
C.add(
    "curl_easy_setopt", lambda call: argument(2, groups_in)(call) if "SSL_EC_CURVES" in call.text(1) else ()
)
C.add(
    "CURL_SSLVERSION_TLSv1_0 CURL_SSLVERSION_TLSv1_1 CURL_SSLVERSION_SSLv2 CURL_SSLVERSION_SSLv3",
    fixed("sha-1", note="legacy TLS version"),
    called=False,
)
C.add(
    "SSL_CTX_set_cipher_list SSL_set_cipher_list SSL_CTX_set_ciphersuites SSL_set_ciphersuites",
    argument(1, suites_in),
)
C.match(
    r"WC_ML_(KEM_(?:512|768|1024)|DSA_(?:44|65|87))(?:_DRAFT)?",
    lambda m: Rule(fixed("ml-" + m[1].lower().replace("_", "-")), called=False),
)


def _pkcs11(match: re.Match[str]) -> Rule | None:
    """`CKM_ECDSA_SHA256`, `CKM_AES_GCM`, `CKM_RSA_PKCS_KEY_PAIR_GEN`: a mechanism of a token or HSM."""
    name = re.sub(r"_(?:KEY_PAIR_GEN|KEY_GEN|KEY_WRAP\w*|GENERAL|PAD|DERIVE|PARAMETER_GEN)$", "", match[1])
    for start, primitive in _PKCS11:
        if name.startswith(start):
            return Rule(fixed(primitive), called=False)
    if "_HMAC" in name:
        return Rule(
            fixed({"SHA_1_HMAC": "hmac-sha-1", "MD5_HMAC": "hmac-md5"}.get(name, "hmac")), called=False
        )
    if "_RSA_" in name:
        return Rule(fixed("rsa", *(["sha-1"] if name.startswith("SHA1") else [])), called=False)
    primitives = parse_algorithm(name)
    return Rule(fixed(*primitives), called=False) if primitives else None


_PKCS11 = (
    ("ML_KEM", "ml-kem"), ("ML_DSA", "ml-dsa"), ("HASH_ML_DSA", "ml-dsa"), ("SLH_DSA", "slh-dsa"), ("HASH_SLH_DSA", "slh-dsa"),
    ("HSS", "lms"), ("XMSS", "xmss"), ("RSA", "rsa"), ("ECDSA", "ecdsa"), ("ECDH", "ecdh"), ("ECMQV", "mqv"), ("EDDSA", "ed25519"),
    ("EC_MONTGOMERY", "x25519"), ("EC_EDWARDS", "ed25519"), ("EC", "ecdsa"), ("DSA", "dsa"), ("DH_", "dh"), ("AES", "aes"),
    ("DES3", "3des"), ("DES2", "3des"), ("DES", "des"), ("CHACHA20", "chacha20-poly1305"), ("HKDF", "hkdf"), ("PKCS5_PBKD2", "pbkdf2"),
)  # fmt: skip
C.match(r"CKM_(\w+)", _pkcs11)
