package sums

import "github.com/golang-jwt/jwt/v5"

func signing() jwt.SigningMethod {
	return jwt.GetSigningMethod(inner) // expect: hmac
}
