use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, ED25519};
use sha2::{Digest, Sha256};

pub fn fingerprint(data: &[u8]) -> Vec<u8> {
    Sha256::digest(data).to_vec() // expect: sha-256
}

pub fn name(algorithm: iana::Algorithm) -> &'static str {
    match algorithm {
        iana::Algorithm::ML_DSA_44 => "ML-DSA-44",
        iana::Algorithm::ML_DSA_65 | iana::Algorithm::ML_DSA_87 => "ML-DSA",
        _ => "other",
    }
}

const ML_DSA_65: i64 = -49;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same() {
        assert_eq!(fingerprint(b"a"), Sha256::digest(b"a").to_vec());
    }
}

pub fn verifier() -> &'static dyn VerificationAlgorithm {
    &signature::ED25519 // expect: ed25519
}

struct Key(p256::SecretKey);

pub fn new_key() -> Key {
    Key(p256::SecretKey::random(&mut OsRng)) // expect: ecdsa
}

pub fn convert(kind: Kind) -> SignatureScheme {
    match kind {
        Kind::Small => SignatureScheme::RSA_PKCS1_SHA256, // expect: rsa
        Kind::Large => SignatureScheme::ED25519, // expect: ed25519
    }
}
