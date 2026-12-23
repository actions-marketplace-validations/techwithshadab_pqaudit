import org.bouncycastle.crypto.engines.AESEngine;
import org.bouncycastle.crypto.engines.DESEngine;
import org.bouncycastle.crypto.digests.SHA1Digest;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyPairGenerator;

class BouncyCastle {
    void lightweight(byte[] key) {
        BlockCipher aes = new AESEngine(); // expect: aes
        BlockCipher current = AESEngine.newInstance(); // expect: aes
        BlockCipher des = new DESEngine(); // expect: des
        StreamCipher rc4 = new RC4Engine(); // expect: rc4
        GCMBlockCipher gcm = new GCMBlockCipher(new AESEngine()); // expect: aes
        Digest sha1 = new SHA1Digest(); // expect: sha-1
        Digest sha256 = SHA256Digest.newInstance(); // expect: sha-256
        HMac mac = new HMac(new SHA256Digest()); // expect: hmac
        AsymmetricBlockCipher rsa = new RSAEngine(); // expect: rsa
        ECDSASigner ecdsa = new ECDSASigner(); // expect: ecdsa
        Ed25519Signer ed = new Ed25519Signer(); // expect: ed25519
        X25519Agreement x = new X25519Agreement(); // expect: x25519
        PKCS5S2ParametersGenerator kdf = new PKCS5S2ParametersGenerator(new SHA256Digest()); // expect: pbkdf2
        HKDFBytesGenerator hkdf = new HKDFBytesGenerator(new SHA512Digest()); // expect: hkdf
        Argon2BytesGenerator argon = new Argon2BytesGenerator(); // expect: argon2
        MLKEMKeyPairGenerator kem = new MLKEMKeyPairGenerator(); // expect: ml-kem
        MLDSASigner dsa = new MLDSASigner(); // expect: ml-dsa
        kem.init(new MLKEMKeyGenerationParameters(random, MLKEMParameters.ml_kem_1024)); // expect: ml-kem-1024
        SearchEngine search = new SearchEngine();
        ContentDigest content = new ContentDigest();
    }
}
