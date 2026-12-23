package shop;

import java.security.KeyFactory;
import java.security.Signature;
import javax.crypto.Cipher;

class Wrapping {
    Cipher any(KeyWrap wrap) throws Exception {
        return Cipher.getInstance(wrap.getTransformation());
    }

    Cipher one() throws Exception {
        return Cipher.getInstance(Method.FAST.getTransform()); // expect: aes
    }

    Signature chosen(boolean old) throws Exception {
        return Signature.getInstance(name(old)); // expect: dsa, sha-1, ecdsa
    }

    private String name(boolean old) {
        if (old) {
            return "SHA1withDSA";
        }
        return "SHA384withECDSA";
    }

    Signature joined(java.security.Key key) throws Exception {
        return Signature.getInstance("SHA1with" + key.getAlgorithm()); // expect: sha-1
    }

    KeyFactory unknown(java.security.Key key) throws Exception {
        return KeyFactory.getInstance(key.getAlgorithm());
    }

    Signature table(String jwa) throws Exception {
        return Signature.getInstance(Table.toJava(jwa)); // a table of every algorithm chooses none
    }
}
