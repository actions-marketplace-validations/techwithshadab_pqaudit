import okio.ByteString;

class Suites {
    static class Tokens {
        private static final String ALGORITHM = "HmacSHA256";

        byte[] sign(byte[] data) throws Exception {
            return Mac.getInstance(ALGORITHM).doFinal(data); // expect: hmac
        }
    }

    static class Files {
        private static final String ALGORITHM = "AES/GCM/NoPadding";

        Cipher open() throws Exception {
            return Cipher.getInstance(ALGORITHM); // expect: aes
        }
    }

    static class Digests {
        private final String algorithm;

        Digests() {
            this("MD5"); // expect: md5
        }

        Digests(String algorithm) throws Exception {
            MessageDigest.getInstance(algorithm);
        }
    }

    // A list is one setting, and each part of it is reported once.
    static final CipherSuite[] SUITES = {
        CipherSuite.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, // expect: ecdh, rsa, aes-128
        CipherSuite.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384, // expect: aes-256
        CipherSuite.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
    };

    String etag(ByteString body) {
        return body.sha1().hex(); // expect: sha-1
    }
}
