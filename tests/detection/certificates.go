package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
)

func template(kind string) (*x509.Certificate, error) {
	var curve elliptic.Curve
	switch kind {
	case "p384":
		curve = elliptic.P384() // expect: ecdsa
	default:
		curve = elliptic.P256() // expect: ecdsa
	}
	key, err := ecdsa.GenerateKey(curve, rand.Reader) // expect: ecdsa
	if err != nil || key.Curve == elliptic.P521() {
		return nil, err
	}
	return &x509.Certificate{SignatureAlgorithm: x509.ECDSAWithSHA256}, nil // expect: ecdsa
}

func weak(cert *x509.Certificate) bool {
	return cert.SignatureAlgorithm == x509.MD5WithRSA
}

var legacy = x509.SHA1WithRSA // expect: rsa, sha-1

var suites = []uint16{
	tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, // expect: ecdh, ecdsa, aes-256
	tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA,           // expect: rsa, 3des, hmac-sha-1
}
