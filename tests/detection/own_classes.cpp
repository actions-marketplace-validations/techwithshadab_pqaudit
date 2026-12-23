// A class of the project's own: its constructor is a definition, and making one is a use.
class CSHA1 {
    unsigned char buf[64];

public:
    CSHA1();
    explicit CSHA1(int rounds);
    CSHA1& Write(const unsigned char* data, unsigned long len);
};

CSHA1::CSHA1() { Reset(); }

void digest(const unsigned char* data, unsigned long len, unsigned char* out) {
    CSHA1().Write(data, len).Finalize(out); // expect: sha-1
}
