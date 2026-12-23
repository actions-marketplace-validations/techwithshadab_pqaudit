import com.google.cloud.kms.v1.CryptoKeyVersion.CryptoKeyVersionAlgorithm;
import java.util.List;
import software.amazon.awssdk.services.kms.model.*;

class KeyServices {
    void aws(KmsClient kms) {
        kms.createKey(b -> b.keySpec(KeySpec.RSA_3072).keyUsage(KeyUsageType.SIGN_VERIFY)); // expect: rsa
        kms.createKey(b -> b.keySpec("ECC_NIST_P384")); // expect: ecdsa
        kms.createKey(b -> b.keySpec(KeySpec.ML_KEM_768)); // expect: ml-kem-768
        kms.sign(b -> b.signingAlgorithm(SigningAlgorithmSpec.ED25519_SHA_512)); // expect: ed25519
    }

    void google() {
        CryptoKeyVersionTemplate.newBuilder().setAlgorithm(CryptoKeyVersionAlgorithm.RSA_DECRYPT_OAEP_2048_SHA256); // expect: rsa
        CryptoKeyVersionTemplate.newBuilder().setAlgorithm(CryptoKeyVersionAlgorithm.GOOGLE_SYMMETRIC_ENCRYPTION); // expect: aes-256
    }

    void azure(KeyClient client) {
        client.createRsaKey(new CreateRsaKeyOptions("name").setKeySize(2048)); // expect: rsa
        client.createEcKey(new CreateEcKeyOptions("name")); // expect: ecdsa
    }

    void okio(okio.Sink sink) {
        okio.HashingSink.sha1(sink); // expect: sha-1
    }

    static final List<String> ACCEPTED = List.of("RS256", "EdDSA"); // expect: rsa, ed25519
    static final String[] SUITES = {
        "TLS_AES_128_GCM_SHA256", // expect: aes-128
        "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", // expect: ecdh, rsa, aes-256
    };
}
