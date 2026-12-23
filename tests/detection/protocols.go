package main

import (
	"crypto"
	_ "crypto/md5" // expect: md5
	"crypto/tls"

	"golang.org/x/crypto/ssh"
)

var config = &tls.Config{
	MinVersion:       tls.VersionTLS12,
	CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.CurveP256}, // expect: x25519mlkem768, ecdh
}

var old = &tls.Config{MinVersion: tls.VersionTLS10} // expect: sha-1

var shell = ssh.Config{
	KeyExchanges: []string{
		"mlkem768x25519-sha256", // expect: mlkem768x25519-sha256
		"curve25519-sha256",     // expect: x25519
		ssh.KeyExchangeECDHP256, // expect: ecdh
	},
}

// Keys of a map ask which algorithm this is. Values, and keys that switch one on, choose it.
var hashNames = map[crypto.Hash]string{
	crypto.MD5:  "md5",
	crypto.SHA1: "sha1",
}

var enabledHashes = map[crypto.Hash]bool{
	crypto.SHA1: true, // expect: sha-1
}

var allowedHashes = map[crypto.Hash]struct{}{
	crypto.MD5:  {}, // expect: md5
	crypto.SHA1: {}, // expect: sha-1
}

// Lists named for what they turn away.
var unsupportedProtocols = map[string]uint16{
	"tls1.0": tls.VersionTLS10,
	"tls1.1": tls.VersionTLS11,
}
