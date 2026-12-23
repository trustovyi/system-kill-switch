package geoip

import (
	"crypto/ed25519"
	"testing"
)

func TestKeysAreIndependent(t *testing.T) {
	server := ServerKeys()
	if len(server) != 2 || len(ReleaseKey()) != ed25519.PublicKeySize {
		t.Fatal("expected a main and a spare server key, and a release key")
	}
	if server[0].Equal(server[1]) || server[0].Equal(ReleaseKey()) || server[1].Equal(ReleaseKey()) {
		t.Fatal("reused key")
	}
	for _, key := range server {
		if string(key) == lostKey(t) {
			t.Fatal("the lost key of 1.0.2 must not be trusted")
		}
	}
}

func TestKeysVerify(t *testing.T) {
	main, mainPriv, _ := ed25519.GenerateKey(nil)
	spare, sparePriv, _ := ed25519.GenerateKey(nil)
	_, other, _ := ed25519.GenerateKey(nil)
	keys, message := Keys{main, spare}, []byte("message")
	for _, priv := range []ed25519.PrivateKey{mainPriv, sparePriv} {
		if !keys.Verify(message, ed25519.Sign(priv, message)) {
			t.Fatal("a trusted key was refused")
		}
	}
	if keys.Verify(message, ed25519.Sign(other, message)) || keys.Verify([]byte("changed"), ed25519.Sign(sparePriv, message)) || keys.Verify(message, nil) {
		t.Fatal("a forged signature was accepted")
	}
	if (Keys{}).Valid() || (Keys{main, nil}).Valid() || (Keys{main, nil}).Verify(message, ed25519.Sign(mainPriv, message)) {
		t.Fatal("an incomplete key list was accepted")
	}
}

func lostKey(t *testing.T) string {
	t.Helper()
	oldMain, oldSpare := publicKey, spareKey
	defer func() { publicKey, spareKey = oldMain, oldSpare }()
	publicKey, spareKey = "czJalGjjYoPSMKFy9MtlTFdwFSNumgv3y8olEYnRJ0s", ""
	return string(ServerKeys()[0])
}
