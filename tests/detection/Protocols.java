import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;

class Protocols {
    void configure(SSLParameters parameters, SSLSocket socket) throws Exception {
        SSLContext.getInstance("TLS");
        SSLContext.getInstance("TLSv1.1"); // expect: sha-1
        parameters.setNamedGroups(new String[] {"X25519MLKEM768", "secp256r1"}); // expect: x25519mlkem768, ecdh
        socket.setEnabledProtocols(new String[] {"TLSv1.3", "TLSv1.2"});
        socket.setEnabledProtocols(new String[] {"TLSv1.2", "TLSv1"}); // expect: sha-1
        System.setProperty("jdk.tls.namedGroups", "x25519,ffdhe2048"); // expect: x25519, dh
        System.setProperty("user.home", "x25519");
    }
}
