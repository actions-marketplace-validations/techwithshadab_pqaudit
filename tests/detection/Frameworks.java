import static org.example.Tools.*;

class Frameworks {
    void codec(String text) {
        String a = DigestUtils.md5Hex(text); // expect: md5
        String b = DigestUtils.sha1Hex(text); // expect: sha-1
        String c = DigestUtils.sha256Hex(text); // expect: sha-256
        HashCode d = Hashing.sha256().hashString(text, UTF_8); // expect: sha-256
        HashCode e = Hashing.md5().hashString(text, UTF_8); // expect: md5
        String f = Report.sha256(text);
        int g = Hashing.murmur3_32().hashInt(1).asInt();
    }

    void passwords() {
        PasswordEncoder bcrypt = new BCryptPasswordEncoder(12); // expect: bcrypt
        PasswordEncoder argon = Argon2PasswordEncoder.defaultsForSpringSecurity_v5_8(); // expect: argon2
        PasswordEncoder pbkdf2 = Pbkdf2PasswordEncoder.defaultsForSpringSecurity_v5_8(); // expect: pbkdf2
        PasswordEncoder scrypt = new SCryptPasswordEncoder(65536, 8, 1, 32, 16); // expect: scrypt
        BytesEncryptor stronger = Encryptors.stronger(password, salt); // expect: aes-256, pbkdf2
    }

    void tokens() {
        Jwts.builder().subject("a").signWith(key, Jwts.SIG.RS256).compact(); // expect: rsa
        Jwts.builder().signWith(SignatureAlgorithm.HS256, secret); // expect: hmac
        Algorithm auth0 = Algorithm.ECDSA256(publicKey, privateKey); // expect: ecdsa
        Algorithm hmac = Algorithm.HMAC256("secret"); // expect: hmac
        JWSHeader header = new JWSHeader(JWSAlgorithm.ES256); // expect: ecdsa
        JWEHeader jwe = new JWEHeader(JWEAlgorithm.RSA_OAEP_256, EncryptionMethod.A256GCM); // expect: rsa, aes-256
        RSAKey jwk = new RSAKeyGenerator(2048).keyID("1").generate(); // expect: rsa
        String color = Theme.RS256;
    }

    void tink() throws Exception {
        KeysetHandle a = KeysetHandle.generateNew(PredefinedAeadParameters.AES256_GCM); // expect: aes-256
        KeysetHandle b = KeysetHandle.generateNew(KeyTemplates.get("AES128_GCM")); // expect: aes-128
    }
}
