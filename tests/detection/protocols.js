import tls from "node:tls";
import { Client } from "ssh2";

const legacy = "TLSv1.1";
export const server = tls.createServer({
  ecdhCurve: "X25519MLKEM768:X25519", // expect: x25519mlkem768, x25519
  minVersion: "TLSv1", // expect: sha-1
});
tls.connect({ minVersion: legacy }); // expect: sha-1
tls.connect({ minVersion: "TLSv1.3", ecdhCurve: curveFromSettings });
new Client().connect({
  algorithms: {
    kex: [
      "curve25519-sha256@libssh.org", // expect: x25519
      "ecdh-sha2-nistp256", // expect: ecdh
      "diffie-hellman-group14-sha256", // expect: dh
      "diffie-hellman-group1-sha1", // expect: sha-1
    ],
  },
});
log("falling back to curve25519-sha256 because the server is old");
// "ecdh-sha2-nistp521"

// Keys of a table say what belongs to a name.
const kinds = { "curve25519-sha256": "x25519", "diffie-hellman-group14-sha1": "sha-1" };
const enabled = { "curve25519-sha256": true }; // expect: x25519
