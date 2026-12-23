import java.security.*;
import java.security.spec.*;
import javax.crypto.*;
import javax.crypto.spec.*;

/** Cipher.getInstance("DES") in a comment is not a use. */
public class Jca {
    private static final String TRANSFORMATION = "AES/GCM/NoPadding";
    private static final String LEGACY = "DES/ECB/PKCS5Padding";
    private static final String DEFAULT_LEGACY = LEGACY;
    static final String HELP = "Never call MessageDigest.getInstance(\"MD5\") here";

    enum Mode { DES, AES, RSA }

    void ciphers(byte[] key, byte[] iv) throws GeneralSecurityException {
        Cipher gcm = Cipher.getInstance("AES/GCM/NoPadding"); // expect: aes
        Cipher byConstant = Cipher.getInstance(TRANSFORMATION); // expect: aes
        Cipher byTwoConstants = Cipher.getInstance(DEFAULT_LEGACY); // expect: des
        Cipher provider = Cipher.getInstance("DESede/CBC/PKCS5Padding", "BC"); // expect: 3des
        Cipher sized = Cipher.getInstance("AES_256/GCM/NoPadding"); // expect: aes-256
        Cipher chacha = Cipher.getInstance("ChaCha20-Poly1305"); // expect: chacha20-poly1305
        Cipher rsa = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding"); // expect: rsa
        Cipher rc4 = Cipher.getInstance("ARCFOUR"); // expect: rc4
        Cipher blowfish = Cipher.getInstance("Blowfish/CBC/PKCS5Padding"); // expect: blowfish
        gcm.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, iv)); // expect: aes
        rc4.init(Cipher.ENCRYPT_MODE, loadKey());
        Cipher.getInstance( // expect: des
            "DES/CBC/PKCS5Padding"
        );
    }

    void digests(boolean strong) throws GeneralSecurityException {
        MessageDigest md5 = MessageDigest.getInstance("MD5"); // expect: md5
        MessageDigest sha1 = MessageDigest.getInstance("SHA"); // expect: sha-1
        MessageDigest sha256 = MessageDigest.getInstance("SHA-256"); // expect: sha-256
        MessageDigest sha3 = MessageDigest.getInstance("SHA3-512"); // expect: sha3-512
        MessageDigest either = MessageDigest.getInstance(strong ? "SHA-512" : "SHA-1"); // expect: sha-512, sha-1
        Mac mac = Mac.getInstance("HmacSHA256"); // expect: hmac
        Mac old = Mac.getInstance("HmacSHA1"); // expect: hmac-sha-1
        String configured = System.getProperty("app.digest", "SHA-384");
        MessageDigest fromConfig = MessageDigest.getInstance(configured); // expect: sha-384
    }

    void keys() throws GeneralSecurityException {
        KeyPairGenerator rsa = KeyPairGenerator.getInstance("RSA"); // expect: rsa
        rsa.initialize(3072);
        KeyPairGenerator ec = KeyPairGenerator.getInstance("EC"); // expect: ecdsa
        ec.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPairGenerator ed = KeyPairGenerator.getInstance("Ed25519"); // expect: ed25519
        KeyPairGenerator dh = KeyPairGenerator.getInstance("DiffieHellman"); // expect: dh
        KeyPairGenerator dsa = KeyPairGenerator.getInstance("DSA"); // expect: dsa
        KeyGenerator aes = KeyGenerator.getInstance("AES"); // expect: aes-256
        aes.init(256);
        KeyAgreement agreement = KeyAgreement.getInstance("X25519"); // expect: x25519
        KeyAgreement ecdh = KeyAgreement.getInstance("ECDH"); // expect: ecdh
        SecretKeyFactory pbkdf2 = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256"); // expect: pbkdf2
        KeyFactory factory = KeyFactory.getInstance("RSA"); // expect: rsa
        KeyStore store = KeyStore.getInstance("PKCS12");
        SecureRandom random = SecureRandom.getInstance("SHA1PRNG");
        CertificateFactory certificates = CertificateFactory.getInstance("X.509");
    }

    void signatures() throws GeneralSecurityException {
        Signature rsa = Signature.getInstance("SHA256withRSA"); // expect: rsa
        Signature weak = Signature.getInstance("SHA1withRSA"); // expect: rsa, sha-1
        Signature ecdsa = Signature.getInstance("SHA384withECDSA"); // expect: ecdsa
        Signature pss = Signature.getInstance("RSASSA-PSS"); // expect: rsa
        Signature ed = Signature.getInstance("EdDSA"); // expect: ed25519
    }

    void postQuantum() throws GeneralSecurityException {
        KeyPairGenerator kem = KeyPairGenerator.getInstance("ML-KEM"); // expect: ml-kem
        kem.initialize(NamedParameterSpec.ML_KEM_768); // expect: ml-kem-768
        KEM encapsulator = KEM.getInstance("ML-KEM-768"); // expect: ml-kem-768
        Signature dsa = Signature.getInstance("ML-DSA-65"); // expect: ml-dsa-65
        KeyPairGenerator slh = KeyPairGenerator.getInstance("SLH-DSA-SHA2-128s", "BC"); // expect: slh-dsa
        KeyPairGenerator draft = KeyPairGenerator.getInstance("Kyber768", "BCPQC"); // expect: kyber
    }

    private Cipher cipherFor(String algorithm) throws GeneralSecurityException {
        return Cipher.getInstance(algorithm);
    }

    private byte[] digest(byte[] data, String algorithm) throws GeneralSecurityException {
        return MessageDigest.getInstance(algorithm).digest(data);
    }

    void wrappers(byte[] data) throws GeneralSecurityException {
        cipherFor("DESede"); // expect: 3des
        cipherFor(TRANSFORMATION); // expect: aes
        digest(data, "MD5"); // expect: md5
        digest(data, "SHA-256"); // expect: sha-256
        log("MD5");
        log(Mode.DES.name());
        String aes = "AES is approved";
    }

    void fromElsewhere(Config config) throws GeneralSecurityException {
        Cipher unknown = Cipher.getInstance(config.algorithm());
        Cipher other = Cipher.getInstance(Settings.ALGORITHM); // miss: aes
    }
}
