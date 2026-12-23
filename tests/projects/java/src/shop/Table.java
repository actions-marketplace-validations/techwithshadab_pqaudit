package shop;

class Table {
    static String toJava(String jwa) {
        switch (jwa) {
            case "RS256": return "SHA256withRSA";
            case "RS384": return "SHA384withRSA";
            case "RS512": return "SHA512withRSA";
            case "ES256": return "SHA256withECDSA";
            case "ES384": return "SHA384withECDSA";
            case "ES512": return "SHA512withECDSA";
            case "EdDSA": return "Ed25519";
            default: throw new IllegalArgumentException(jwa);
        }
    }
}
