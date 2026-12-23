package main

import (
	"crypto/tls"

	"example.com/app/internal/sums"
	"github.com/golang-jwt/jwt/v5"
)

func main() {
	sums.Method("ES256")                // expect: ecdsa
	jwt.GetSigningMethod(sums.Default)  // expect: rsa
	other.Method("RS256")
	_ = tls.Config{}
}
