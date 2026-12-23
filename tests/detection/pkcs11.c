#include <pkcs11.h>

static CK_MECHANISM sign = {CKM_ECDSA_SHA256, NULL, 0}; /* expect: ecdsa */
static CK_MECHANISM wrap = {CKM_AES_GCM, NULL, 0}; /* expect: aes */
static CK_MECHANISM pair = {CKM_RSA_PKCS_KEY_PAIR_GEN, NULL, 0}; /* expect: rsa */
static CK_MECHANISM mac = {CKM_SHA256_HMAC, NULL, 0}; /* expect: hmac */
static CK_MECHANISM kem = {CKM_ML_KEM, NULL, 0}; /* expect: ml-kem */

int is_rsa(CK_MECHANISM_TYPE type) {
    switch (type) {
    case CKM_RSA_PKCS:
        return 1;
    default:
        return type == CKM_SHA256_RSA_PKCS;
    }
}
