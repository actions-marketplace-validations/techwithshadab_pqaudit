#include <oqs/oqs.h>
#include <sodium.h>
#include <mbedtls/aes.h>

void liboqs(void)
{
    OQS_KEM *kem = OQS_KEM_new(OQS_KEM_alg_ml_kem_768);     /* expect: ml-kem-768 */
    OQS_SIG *sig = OQS_SIG_new(OQS_SIG_alg_ml_dsa_65);      /* expect: ml-dsa-65 */
    OQS_KEM *named = OQS_KEM_new("ML-KEM-1024");            /* expect: ml-kem-1024 */
    OQS_SIG *falcon = OQS_SIG_new(OQS_SIG_alg_falcon_512);  /* expect: fn-dsa */
    OQS_KEM_free(kem);
}

void boringssl(void)
{
    MLKEM768_generate_key(encoded, seed, &priv);            /* expect: ml-kem-768 */
    ED25519_sign(sig, msg, len, key);                       /* expect: ed25519 */
    X25519(shared, priv, peer);                             /* expect: x25519 */
    EVP_AEAD_CTX_init(&ctx, EVP_aead_aes_256_gcm(), key, 32, 16, NULL); /* expect: aes-256 */
}

void sodium(void)
{
    crypto_secretbox_easy(c, m, len, nonce, key);           /* expect: salsa20 */
    crypto_box_easy(c, m, len, nonce, pk, sk);              /* expect: x25519 */
    crypto_sign_detached(sig, NULL, m, len, sk);            /* expect: ed25519 */
    crypto_aead_xchacha20poly1305_ietf_encrypt(c, &n, m, len, NULL, 0, NULL, nonce, key); /* expect: xchacha20-poly1305 */
    crypto_pwhash(key, 32, pw, len, salt, ops, mem, alg);   /* expect: argon2 */
    crypto_generichash(hash, 32, m, len, NULL, 0);          /* expect: blake2b */
    unsigned char nonce[crypto_secretbox_NONCEBYTES];
}

void mbed(void)
{
    mbedtls_aes_setkey_enc(&aes, key, 256);                 /* expect: aes-256 */
    mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, key, 128); /* expect: aes-128 */
    mbedtls_rsa_gen_key(&rsa, f, &rng, 2048, 65537);        /* expect: rsa */
    mbedtls_ecdsa_sign(&grp, &r, &s, &d, buf, len, f, &rng); /* expect: ecdsa */
    mbedtls_sha256(in, len, out, 0);                        /* expect: sha-256 */
    mbedtls_md5(in, len, out);                              /* expect: md5 */
    mbedtls_aes_init(&aes);
    mbedtls_printf("sha256");
}

void platform(void)
{
    CC_SHA1(data, len, digest);                             /* expect: sha-1 */
    CCCrypt(kCCEncrypt, kCCAlgorithmDES, 0, key, 8, iv, in, len, out, sz, &n); /* expect: des */
    BCryptOpenAlgorithmProvider(&h, BCRYPT_SHA256_ALGORITHM, NULL, 0); /* expect: sha-256 */
    CryptGenKey(prov, CALG_RC4, 0, &hkey);                  /* expect: rc4 */
    gnutls_cipher_init(&hd, GNUTLS_CIPHER_AES_256_GCM, &k, &iv); /* expect: aes-256 */
    gcry_md_open(&hd, GCRY_MD_SHA512, 0);                   /* expect: sha-512 */
}

/* Nettle */
void nettle_hash(struct sha1_ctx *ctx, unsigned length, const unsigned char *data) {
    sha1_init(ctx); /* expect: sha-1 */
}
