package keyservices

import (
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"

	"cloud.google.com/go/kms/apiv1/kmspb"
	"cloud.google.com/go/security/privateca/apiv1/privatecapb"
	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azkeys"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/golang-jwt/jwt/v5"
)

func aws() {
	kms.CreateKeyInput{KeySpec: types.KeySpecEccNistP256}                                // expect: ecdsa
	kms.CreateKeyInput{KeySpec: types.KeySpecRsa4096}                                    // expect: rsa
	kms.CreateKeyInput{KeySpec: types.KeySpecMlDsa65}                                    // expect: ml-dsa-65
	kms.CreateKeyInput{KeySpec: types.KeySpecSymmetricDefault}                           // expect: aes-256
	kms.SignInput{SigningAlgorithm: types.SigningAlgorithmSpecRsassaPssSha256}           // expect: rsa
	kms.SignInput{SigningAlgorithm: types.SigningAlgorithmSpecEcdsaSha384}               // expect: ecdsa
	kms.GenerateDataKeyPairInput{KeyPairSpec: types.DataKeyPairSpecEccSecgP256k1}        // expect: secp256k1
	kms.CreateKeyInput{KeyUsage: types.KeyUsageTypeSignVerify}
}

func google() {
	kmspb.CryptoKeyVersionTemplate{Algorithm: kmspb.CryptoKeyVersion_EC_SIGN_P256_SHA256}   // expect: ecdsa
	kmspb.CryptoKeyVersionTemplate{Algorithm: kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_65}     // expect: ml-dsa-65
	kmspb.CryptoKeyVersionTemplate{Algorithm: kmspb.CryptoKeyVersion_KEM_XWING}             // expect: x-wing
	_ = privatecapb.CertificateAuthority_RSA_PKCS1_2048_SHA256                              // expect: rsa
	_ = kmspb.CryptoKeyVersion_ENABLED
}

func azure() {
	azkeys.CreateKeyParameters{Kty: to.Ptr(azkeys.KeyTypeEC)}  // expect: ecdsa
	azkeys.CreateKeyParameters{Kty: to.Ptr(azkeys.KeyTypeRSA)} // expect: rsa
}

func sign(key *rsa.PrivateKey, digest []byte, signer crypto.Signer, any crypto.PrivateKey) {
	key.Sign(rand.Reader, digest, crypto.SHA256) // expect: rsa
	key.Decrypt(rand.Reader, digest, nil)        // expect: rsa
	signer.Sign(rand.Reader, digest, crypto.SHA256)
	if private, ok := any.(*ecdsa.PrivateKey); ok {
		private.Sign(rand.Reader, digest, crypto.SHA256) // expect: ecdsa
	}
}

var accepted = []string{
	"RS256", // expect: rsa
	"ES256", // expect: ecdsa
	"EdDSA", // expect: ed25519
}

var one = []string{"PS512"} // expect: rsa
var unsupportedAlgorithms = []string{"HS256", "RS384"}
var names = map[string]string{"RS256": "a", "ES256": "b"}

func method(name string) jwt.SigningMethod {
	if name == "RS256" || contains(name, "ES256") {
		return nil
	}
	return jwt.GetSigningMethod("ES384") // expect: ecdsa
}

var suites = config{Suites: []string{
	"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", // expect: ecdh, ecdsa, aes-128
	"TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", // expect: rsa, chacha20-poly1305
}}
var translate = map[string]string{"ECDHE-RSA-AES256-SHA": "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA"}

func bits(alg string) int {
	switch alg {
	case "RS256", "ES256", "HS256":
		return 256
	case "ML-DSA-44", "ML-DSA-65":
		return 0
	}
	return 512
}

func allowed(alg string) bool {
	return slices.Contains([]string{"RS256", "ES256"}, alg)
}

var header = jws.Header{Algorithm: "RS256", Typ: "JWT"} // expect: rsa
var published = map[string]string{"alg": "ES256", "use": "sig"} // expect: ecdsa

func curve(c ecdh.Curve) int {
	switch c {
	case ecdh.P256():
		return 256
	case ecdh.P384(), ecdh.P521():
		return 521
	}
	return 0
}

var (
	SigningMethodES384 *SigningMethodECDSA
)

func init() {
	SigningMethodES384 = &SigningMethodECDSA{Name: "ES384"}
}
