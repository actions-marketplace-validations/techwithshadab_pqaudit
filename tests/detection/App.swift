import CryptoKit
import Foundation

// Insecure.MD5 in a comment is not a use
let note = "SHA256.hash is fine"

func protect(data: Data, key: SymmetricKey) throws {
    let box = try AES.GCM.seal(data, using: key) // expect: aes
    let chacha = try ChaChaPoly.seal(data, using: key) // expect: chacha20-poly1305
    let digest = SHA256.hash(data: data) // expect: sha-256
    let old = Insecure.MD5.hash(data: data) // expect: md5
    let mac = HMAC<SHA256>.authenticationCode(for: data, using: key) // expect: hmac
    let signing = P256.Signing.PrivateKey() // expect: ecdsa
    let agreement = Curve25519.KeyAgreement.PrivateKey() // expect: x25519
    let ed = Curve25519.Signing.PrivateKey() // expect: ed25519
    let kem = try MLKEM768.PrivateKey() // expect: ml-kem-768
    let dsa = try MLDSA65.PrivateKey() // expect: ml-dsa-65
    let hybrid = try XWingMLKEM768X25519.PrivateKey() // expect: x-wing
    CC_MD5(bytes, length, &out) // expect: md5
    let report = SHA256Report(data)
}

func tag(_ data: Data, key: SymmetricKey) -> Data {
    Data(HMAC<Insecure.SHA1>.authenticationCode(for: data, using: key)) // expect: hmac-sha-1
}

func isRSA(_ type: String) -> Bool {
    switch type {
    case String(kSecAttrKeyTypeRSA): return true
    default: return type == String(kSecAttrKeyTypeECSECPrimeRandom)
    }
}
