package detection

import (
	stdaes "crypto/aes"
	"crypto/des"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/md5"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rc4"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/bcrypt"
	"golang.org/x/crypto/blake2b"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/hkdf"
	"golang.org/x/crypto/nacl/box"
	"golang.org/x/crypto/pbkdf2"
	"golang.org/x/crypto/scrypt"

	"example.org/report/sha256sum"
)

// md5.New() in a comment is not a use.
const help = "use sha256.New() and not md5.New()"

func ciphers(key []byte) {
	block, _ := stdaes.NewCipher(key)      // expect: aes
	legacy, _ := des.NewTripleDESCipher(key) // expect: 3des
	single, _ := des.NewCipher(key)        // expect: des
	stream, _ := rc4.NewCipher(key)        // expect: rc4
	aead, _ := chacha20poly1305.New(key)   // expect: chacha20-poly1305
	wide, _ := chacha20poly1305.NewX(key)  // expect: xchacha20-poly1305
	gcm, _ := cipher.NewGCM(block)
	use(block, legacy, single, stream, aead, wide, gcm)
}

func digests(data []byte) {
	a := md5.Sum(data)       // expect: md5
	b := sha1.New()          // expect: sha-1
	c := sha256.Sum256(data) // expect: sha-256
	d := sha512.New384()     // expect: sha-384
	e := sha512.Sum512(data) // expect: sha-512
	f, _ := blake2b.New256(nil) // expect: blake2b
	g := sha256sum.Report(data)
	h := hmac.New(sha256.New, key) // expect: hmac
	i := hmac.New(sha1.New, key)   // expect: hmac-sha-1
	use(a, b, c, d, e, f, g, h, i)
}

func keys() {
	r, _ := rsa.GenerateKey(rand.Reader, 2048)                     // expect: rsa
	e, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)        // expect: ecdsa
	_, ed, _ := ed25519.GenerateKey(rand.Reader)                   // expect: ed25519
	x, _ := ecdh.X25519().GenerateKey(rand.Reader)                 // expect: x25519
	p, _ := ecdh.P256().GenerateKey(rand.Reader)                   // expect: ecdh
	k, _ := mlkem.GenerateKey768()                                 // expect: ml-kem-768
	big, _ := mlkem.GenerateKey1024()                              // expect: ml-kem-1024
	shared, _ := curve25519.X25519(scalar, point)                  // expect: x25519
	pub, priv, _ := box.GenerateKey(rand.Reader)                   // expect: x25519
	use(r, e, ed, x, p, k, big, shared, pub, priv)
}

func signatures(digest []byte) {
	rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest) // expect: rsa
	rsa.SignPSS(rand.Reader, key, crypto.SHA512, digest, nil) // expect: rsa
	rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, msg, nil) // expect: rsa
	ecdsa.SignASN1(rand.Reader, key, digest)                  // expect: ecdsa
	ed25519.Sign(key, msg)                                    // expect: ed25519
	ed25519.Verify(pub, msg, sig)                             // expect: ed25519
}

func derive(password, salt []byte) {
	pbkdf2.Key(password, salt, 600000, 32, sha256.New)    // expect: pbkdf2
	hkdf.New(sha256.New, secret, salt, info)              // expect: hkdf
	scrypt.Key(password, salt, 32768, 8, 1, 32)           // expect: scrypt
	argon2.IDKey(password, salt, 1, 64*1024, 4, 32)       // expect: argon2
	bcrypt.GenerateFromPassword(password, 12)             // expect: bcrypt
}

func transport() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		CurvePreferences: []tls.CurveID{
			tls.X25519MLKEM768, // expect: x25519mlkem768
			tls.X25519,         // expect: x25519
			tls.CurveP256,      // expect: ecdh
		},
	}
}

func check(cert *x509.Certificate) bool {
	return cert.SignatureAlgorithm == x509.SHA1WithRSA
}

type sha256Report struct{ md5 string }

func (r sha256Report) New() string { return r.md5 }
