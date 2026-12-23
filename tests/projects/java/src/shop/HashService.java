package shop;

public interface HashService {
    byte[] hash(byte[] data, String algorithm);
    void describe(byte[] data, String text);
}
