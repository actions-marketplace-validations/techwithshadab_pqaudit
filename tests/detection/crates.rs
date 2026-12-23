use aes_gcm::{Aes256Gcm, KeyInit};
use ed25519_dalek::SigningKey;
use hmac::{Hmac, Mac};
use md5::Md5 as Fingerprint;
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

/// Sha1::new() in a comment is not a use.
const HELP: &str = "Md5::new() is not allowed";

struct Sha256Report { md5: String }

fn ciphers(key: &[u8]) {
    let cipher = Aes256Gcm::new(key.into()); // expect: aes-256
    let small = aes_gcm::Aes128Gcm::new_from_slice(key).unwrap(); // expect: aes-128
    let chacha = ChaCha20Poly1305::new(key.into()); // expect: chacha20-poly1305
    let sealing = LessSafeKey::new(UnboundKey::new(&aead::AES_256_GCM, key).unwrap()); // expect: aes-256
    let openssl = Cipher::aes_128_cbc(); // expect: aes-128
}

fn digests(data: &[u8]) {
    let a = Sha256::digest(data); // expect: sha-256
    let mut b = Fingerprint::new(); // expect: md5
    let c = sha1::Sha1::digest(data); // expect: sha-1
    let d = digest::digest(&digest::SHA256, data); // expect: sha-256
    let e = MessageDigest::sha512(); // expect: sha-512
    let mut mac = HmacSha256::new_from_slice(key).unwrap(); // expect: hmac
    let f = blake3::hash(data); // expect: blake3
    pbkdf2_hmac::<Sha256>(password, salt, 600_000, &mut key); // expect: pbkdf2
    let g = Argon2::default().hash_password(password, &salt); // expect: argon2
}

fn keys() {
    let rsa = RsaPrivateKey::new(&mut rng, 2048).unwrap(); // expect: rsa
    let signing = SigningKey::generate(&mut OsRng); // expect: ed25519
    let x = x25519_dalek::EphemeralSecret::random_from_rng(OsRng); // expect: x25519
    let k = k256::ecdsa::SigningKey::random(&mut rng); // expect: secp256k1
    let (dk, ek) = MlKem768::generate(&mut rng); // expect: ml-kem-768
    let ring = agreement::EphemeralPrivateKey::generate(&agreement::X25519, &rng); // expect: x25519
    let verify = UnparsedPublicKey::new(&signature::RSA_PKCS1_2048_8192_SHA256, der); // expect: rsa
    let old = Rsa::generate(1024).unwrap(); // expect: rsa
    let groups = vec![X25519MLKEM768, X25519]; // expect: x25519mlkem768
    let report = Sha256Report::new();
}

type Aes128CbcEnc = cbc::Encryptor<aes::Aes128>; // expect: aes-128

fn generic(key: &[u8], ikm: &[u8]) {
    let hkdf = Hkdf::<Sha256>::new(Some(salt), ikm); // expect: hkdf
    let mac = Hmac::<Sha256>::new_from_slice(key).unwrap(); // expect: hmac
    let ctr = ctr::Ctr64BE::<aes::Aes256>::new(key.into(), iv.into()); // expect: aes-256
    let names: Vec<String> = Vec::new();
}

mod aliases {
    type HmacBlake2s = hmac::SimpleHmac<Blake2s256>;
    type Aes256Ctr = ctr::Ctr128BE<aes::Aes256>; // expect: aes-256

    struct Holder {
        key: EncapsulationKey<MlKem1024>,
    }

    fn shared(peer: &PublicKey) -> SharedSecret {
        x25519::StaticSecret::random_from_rng(OsRng).diffie_hellman(peer) // expect: x25519
    }

    fn tag(key: &[u8]) -> HmacBlake2s {
        HmacBlake2s::new_from_slice(key).unwrap() // expect: hmac
    }
}

fn token_header() -> jsonwebtoken::Header {
    jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256) // expect: rsa
}
