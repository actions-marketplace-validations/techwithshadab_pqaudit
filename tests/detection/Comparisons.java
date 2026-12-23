import com.example.crypto.Settings;
import java.security.KeyStore;
import javax.xml.crypto.dsig.DigestMethod;
import javax.xml.crypto.dsig.SignatureMethod;

/** Asking which algorithm something is does not use it. Choosing one does. */
class Comparisons {
    private String method = SignatureMethod.RSA_SHA1; // expect: rsa, sha-1

    boolean supported(String name, SignatureAlgorithm algorithm) {
        if (algorithm == SignatureAlgorithm.RS256 || SignatureAlgorithm.ES256.equals(algorithm)) {
            return true;
        }
        if (name.equals(SignatureMethod.RSA_SHA1)) {
            return false;
        }
        switch (algorithm) {
            case SignatureAlgorithm.PS256:
            case SignatureAlgorithm.PS384, SignatureAlgorithm.PS512:
                return true;
            default:
                return false;
        }
    }

    Object load(SignatureAlgorithm algorithm) {
        return switch (algorithm) {
            case SignatureAlgorithm.ES256, SignatureAlgorithm.ES384, SignatureAlgorithm.ES512 ->
                loadKey(algorithm);
            default -> null;
        };
    }

    SignatureAlgorithm fallback() {
        return SignatureAlgorithm.HS256; // expect: hmac
    }

    void constantsFromElsewhere() throws Exception {
        MessageDigest.getInstance(Settings.DIGEST_SHA256); // expect: sha-256
        Cipher.getInstance(Settings.CIPHER_TRANSFORMATION);
        KeyGenerator.getInstance(Settings.KEY_ALGORITHM_AES); // expect: aes
        Keys.hmacShaKeyFor(secret); // expect: hmac
    }
}
