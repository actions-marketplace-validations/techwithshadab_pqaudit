package shop;

import java.security.MessageDigest;

class Digester {
    private final String algorithm;
    private final int rounds;

    Digester(String algorithm, int rounds) {
        this.algorithm = algorithm;
        this.rounds = rounds;
    }

    byte[] run(byte[] data) throws Exception {
        return MessageDigest.getInstance(this.algorithm).digest(data);
    }
}
