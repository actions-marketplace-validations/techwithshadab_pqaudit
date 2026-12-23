package shop;

public enum KeyWrap {
    OLD("RSA/ECB/PKCS1Padding", 1), // expect: rsa
    NEW("RSA/ECB/OAEPPadding", 2); // expect: rsa

    private final String transformation;
    private final int version;

    KeyWrap(String transformation, int version) {
        this.transformation = transformation;
        this.version = version;
    }

    public String getTransformation() {
        return transformation;
    }
}
