package suites

import "crypto/tls"

// The name this suite had before Go 1.14, which still works.
var old = []uint16{tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305} // expect: ecdh, rsa, chacha20-poly1305
