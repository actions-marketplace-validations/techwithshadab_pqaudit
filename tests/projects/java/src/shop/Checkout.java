package shop;

import java.security.MessageDigest;
import java.security.Signature;
import javax.crypto.Cipher;
import static shop.Algorithms.CIPHER;

class Checkout {
    byte[] sign(byte[] data) throws Exception {
        Signature signer = Signature.getInstance(Algorithms.SIGNATURE); // expect: rsa
        MessageDigest digest = MessageDigest.getInstance(Algorithms.DIGEST); // expect: md5
        Cipher cipher = Cipher.getInstance(CIPHER); // expect: aes
        return signer.sign();
    }

    byte[] viaHelper(byte[] data) throws Exception {
        Hashing.digest("a label", data);
        return Hashing.digest("SHA-1", data); // expect: sha-1
    }

    void viaService(HashService service, byte[] data) {
        service.hash(data, "SHA-512"); // expect: sha-512
        service.describe(data, "SHA-1");
        new Digester("MD5", 1000).run(data); // expect: md5
    }

    void other(Labels labels) {
        labels.hash(null, "SHA-1"); // another class with a method of this name
    }
}
