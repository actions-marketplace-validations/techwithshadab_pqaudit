package detection

import (
	"github.com/cloudflare/circl/kem/kyber/kyber768"
	"github.com/cloudflare/circl/kem/mlkem/mlkem768"
	"github.com/cloudflare/circl/kem/schemes"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/golang-jwt/jwt/v5"
	"github.com/open-quantum-safe/liboqs-go/oqs"
)

const kemName = "ML-KEM-768"

func circl() {
	pk, sk, _ := mlkem768.GenerateKeyPair(rand.Reader) // expect: ml-kem-768
	dpk, dsk, _ := mldsa65.GenerateKey(rand.Reader)    // expect: ml-dsa-65
	kpk, ksk, _ := kyber768.GenerateKeyPair(nil)       // expect: kyber
	scheme := schemes.ByName("ML-KEM-1024")            // expect: ml-kem-1024
	use(pk, sk, dpk, dsk, kpk, ksk, scheme)
}

func liboqs() {
	client := oqs.KeyEncapsulation{}
	client.Init(kemName, nil) // expect: ml-kem-768
	signer := oqs.Signature{}
	signer.Init("ML-DSA-65", nil) // expect: ml-dsa-65
	widget.Init("main", nil)
}

func tokens() {
	jwt.NewWithClaims(jwt.SigningMethodRS256, claims) // expect: rsa
	jwt.NewWithClaims(jwt.SigningMethodHS256, claims) // expect: hmac
	jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims) // expect: ed25519
}
