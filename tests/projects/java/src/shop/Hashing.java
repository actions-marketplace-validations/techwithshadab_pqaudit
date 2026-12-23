package shop;

import java.security.MessageDigest;
import javax.crypto.Mac;

public class Hashing implements HashService {
    public static byte[] digest(String name, byte[] data) throws Exception {
        return MessageDigest.getInstance(name).digest(data);
    }

    @Override
    public byte[] hash(byte[] data, String algorithm) {
        try {
            return MessageDigest.getInstance(algorithm).digest(data);
        } catch (Exception e) {
            return null;
        }
    }

    private static Mac mac(String name) throws Exception {
        return Mac.getInstance(name);
    }
}
