#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <openssl/ssl.h>

#define CIPHER_NAME "AES-256-GCM"
#define DIGEST_NAME "SHA2-256"

/* EVP_des_cbc() in a comment is not a use. */
int RSA_size(const RSA *r);
const EVP_MD *EVP_sha256(void);
unsigned char *MD5(const unsigned char *d, size_t n, unsigned char *md);
static const char *help = "EVP_md5() is not allowed";

static const EVP_CIPHER *pick(const char *name)
{
    return EVP_get_cipherbyname(name);
}

void ciphers(EVP_CIPHER_CTX *ctx, OSSL_LIB_CTX *lib)
{
    EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, iv);     /* expect: aes-256 */
    EVP_EncryptInit_ex(ctx, EVP_aes_128_cbc(), NULL, key, iv);     /* expect: aes-128 */
    EVP_DecryptInit_ex(ctx, EVP_des_ede3_cbc(), NULL, key, iv);    /* expect: 3des */
    EVP_DecryptInit_ex(ctx, EVP_rc4(), NULL, key, NULL);           /* expect: rc4 */
    const EVP_CIPHER *chacha = EVP_chacha20_poly1305();            /* expect: chacha20-poly1305 */
    EVP_CIPHER *fetched = EVP_CIPHER_fetch(lib, "AES-256-GCM", NULL); /* expect: aes-256 */
    EVP_CIPHER *by_macro = EVP_CIPHER_fetch(lib, CIPHER_NAME, NULL);  /* expect: aes-256 */
    const EVP_CIPHER *by_name = EVP_get_cipherbyname("des-cbc");   /* expect: des */
    pick("aes-128-ctr");                                           /* expect: aes-128 */
    pick("rc2-cbc");                                               /* expect: rc2 */
    AES_set_encrypt_key(key, 128, &schedule);                      /* expect: aes-128 */
    DES_ecb_encrypt(&in, &out, &ks, DES_ENCRYPT);                  /* expect: des */
    EVP_CIPHER_CTX_set_padding(ctx, 0);
}

void digests(EVP_MD_CTX *ctx, OSSL_LIB_CTX *lib)
{
    EVP_DigestInit_ex(ctx, EVP_sha256(), NULL);                    /* expect: sha-256 */
    EVP_DigestInit_ex(ctx, EVP_md5(), NULL);                       /* expect: md5 */
    EVP_MD *md = EVP_MD_fetch(lib, DIGEST_NAME, NULL);             /* expect: sha-256 */
    SHA1(data, len, out);                                          /* expect: sha-1 */
    SHA256_Init(&sha);                                             /* expect: sha-256 */
    HMAC(EVP_sha256(), key, key_len, data, len, out, &out_len);    /* expect: hmac */
    HMAC(EVP_sha1(), key, key_len, data, len, out, &out_len);      /* expect: hmac-sha-1 */
    EVP_Q_digest(lib, "SHA512", NULL, data, len, out, NULL);       /* expect: sha-512 */
    PKCS5_PBKDF2_HMAC(pw, -1, salt, 16, 600000, EVP_sha256(), 32, out); /* expect: pbkdf2 */
    EVP_KDF *kdf = EVP_KDF_fetch(lib, "HKDF", NULL);               /* expect: hkdf */
}

void keys(OSSL_LIB_CTX *lib)
{
    EVP_PKEY *a = EVP_PKEY_Q_keygen(lib, NULL, "RSA", (size_t)2048);       /* expect: rsa */
    EVP_PKEY *b = EVP_RSA_gen(4096);                                       /* expect: rsa */
    EVP_PKEY *c = EVP_EC_gen("P-256");                                     /* expect: ecdsa */
    EVP_PKEY_CTX *d = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL);          /* expect: x25519 */
    EVP_PKEY_CTX *e = EVP_PKEY_CTX_new_from_name(lib, "ML-KEM-768", NULL); /* expect: ml-kem-768 */
    EVP_PKEY_CTX *f = EVP_PKEY_CTX_new_from_name(lib, "ML-DSA-65", NULL);  /* expect: ml-dsa-65 */
    RSA_generate_key_ex(rsa, 1024, e, NULL);                               /* expect: rsa */
    EC_KEY *g = EC_KEY_new_by_curve_name(NID_secp256k1);                   /* expect: secp256k1 */
    EC_KEY *h = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);            /* expect: ecdsa */
    DH_generate_key(dh);                                                   /* expect: dh */
    ECDH_compute_key(out, 32, point, h, NULL);                             /* expect: ecdh */
    ECDSA_sign(0, digest, 32, sig, &sig_len, h);                           /* expect: ecdsa */
    RSA_free(rsa);
    EC_KEY_free(g);
}

void transport(SSL_CTX *ctx)
{
    SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768:X25519");   /* expect: x25519mlkem768, x25519 */
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
    SSL_CTX_set_min_proto_version(ctx, TLS1_VERSION);         /* expect: sha-1 */
}
