package main

import (
	"crypto/ecdh"
	"crypto/rand"
	"fmt"

	"github.com/go-jose/go-jose/v4"
	sha256 "github.com/minio/sha256-simd"
)

func agree(peer *ecdh.PublicKey) ([]byte, error) {
	key, err := ecdh.P256().GenerateKey(rand.Reader) // expect: ecdh
	if err != nil {
		return nil, err
	}
	secret, err := key.ECDH(peer) // expect: ecdh
	digest := sha256.Sum256(secret) // expect: sha-256
	return digest[:], err
}

func check(header jose.Header) error {
	if header.Algorithm != string(jose.ES256) && header.Algorithm != string(jose.RS256) {
		return fmt.Errorf("unexpected algorithm %s", header.Algorithm)
	}
	return nil
}

func compare(data []byte, want [32]byte) bool {
	return want == sha256.Sum256(data) // expect: sha-256
}
