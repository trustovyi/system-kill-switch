package geoip

import (
	"crypto/ed25519"
	"encoding/base64"
)

// Keys lists the server signing keys this build trusts. The server signs with one of them.
type Keys []ed25519.PublicKey

// The private half of the spare key is kept away from the server. If the main one is lost,
// the server switches to the spare, and activation and updates keep working.
var (
	publicKey = "k2QvzQpjAosk9S0pPVXqTYbwTymnaOvBFgVLAQOsVJE"
	spareKey  = "WKG7axNjssggs94jPKwODppvGgEYAls04eOmyoBurOg"
)

func ServerKeys() Keys {
	var keys Keys
	for _, raw := range []string{publicKey, spareKey} {
		if key, err := base64.RawURLEncoding.DecodeString(raw); err == nil && len(key) == ed25519.PublicKeySize {
			keys = append(keys, key)
		}
	}
	return keys
}

// Valid reports whether there is at least one key and every key has the right size.
func (k Keys) Valid() bool {
	for _, key := range k {
		if len(key) != ed25519.PublicKeySize {
			return false
		}
	}
	return len(k) > 0
}

func (k Keys) Verify(message, sig []byte) bool {
	if !k.Valid() {
		return false
	}
	for _, key := range k {
		if ed25519.Verify(key, message, sig) {
			return true
		}
	}
	return false
}
