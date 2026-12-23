package shop;

class Labels {
    void hash(byte[] data, String label) {
        System.out.println(label);
    }

    void mac() {
        Object o = Mac.mac("HmacMD5"); // a private helper of another class cannot be meant
    }
}
