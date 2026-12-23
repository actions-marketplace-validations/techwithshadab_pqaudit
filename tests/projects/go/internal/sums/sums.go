package sums

import (
	"crypto/md5"
	"crypto/sha256"
	"hash"

	"github.com/golang-jwt/jwt/v5"
)

const Default = "RS256"
const inner = "HS256"

func New(name string) hash.Hash {
	switch name {
	case "md5":
		return md5.New() // expect: md5
	}
	return sha256.New() // expect: sha-256
}

func Method(name string) jwt.SigningMethod {
	return jwt.GetSigningMethod(name)
}
