package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/trustovyi/system-kill-switch/geoip"
)

func TestScheduledCountryRefresh(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sign := func(suffix string) geoip.Bundle {
		data := `{"ru":["192.0.2.0/24","2001:db8::/48"],"by":["198.51.100.0/24","2001:db8:1::/48"],"kz":["203.0.113.0/24","2001:db8:2::/48"]}` + suffix
		sum := sha256.Sum256([]byte(data))
		version := hex.EncodeToString(sum[:])
		return geoip.Bundle{Data: data, Version: version, Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, []byte("vpnlock/geo/v1:"+version)))}
	}
	old, next := sign(""), sign(" ")
	old.Grant = "fixture"
	path := filepath.Join(t.TempDir(), "countries.json")
	if err := refreshGeo(path, "", geoip.Keys{pub}, http.Client{}); !errors.Is(err, geoip.ErrMissing) {
		t.Fatal("missing cache must not succeed")
	}
	if err := old.Save(path, geoip.Keys{pub}); err != nil {
		t.Fatal(err)
	}
	before, _ := os.Stat(path)
	var step atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		if r.Method != "POST" || r.URL.Path != "/lock/v1/status" || json.NewDecoder(r.Body).Decode(&body) != nil || len(body) != 3 || len(body["access_nonce"]) != 64 || body["geo_grant"] != "fixture" || body["geo_version"] != old.Version {
			t.Error("unexpected request")
		}
		reply := next
		switch step.Add(1) {
		case 1:
			reply = geoip.Bundle{Version: old.Version}
		case 2:
			reply.Signature = old.Signature
		case 3:
			w.WriteHeader(401)
			return
		}
		json.NewEncoder(w).Encode(map[string]geoip.Bundle{"geo": reply})
	}))
	defer server.Close()
	run := func() error { return refreshGeo(path, server.URL, geoip.Keys{pub}, *server.Client()) }
	if run() != nil {
		t.Fatal("unchanged response failed")
	}
	after, _ := os.Stat(path)
	if !os.SameFile(before, after) {
		t.Fatal("unchanged file replaced")
	}
	if run() == nil || run() == nil {
		t.Fatal("accepted bad response")
	}
	if b, err := geoip.Load(path, geoip.Keys{pub}); err != nil || b.Version != old.Version {
		t.Fatal("lost signed cache")
	}
	// A stale proof, missing proof, wrong binding or generic HTTP failure never authorizes shutdown.
	var stale string
	for _, mode := range []string{"valid", "replay", "foreign", "missing", "unauthorized", "outage"} {
		denied := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var body map[string]string
			json.NewDecoder(r.Body).Decode(&body)
			if mode == "unauthorized" {
				w.WriteHeader(401)
				return
			}
			if mode == "outage" {
				w.WriteHeader(503)
				return
			}
			id := deviceHWID()
			if mode == "foreign" {
				id = "other"
			}
			msg := "sks/no-access/v1:" + id + ":" + body["access_nonce"] + ":" + old.Grant
			proof := base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, []byte(msg)))
			switch mode {
			case "valid":
				stale = proof
			case "replay":
				proof = stale
			case "missing":
				proof = ""
			}
			json.NewEncoder(w).Encode(map[string]string{"access": "expired", "proof": proof})
		}))
		result := refreshGeo(path, denied.URL, geoip.Keys{pub}, *denied.Client())
		denied.Close()
		if errors.Is(result, errNoAccess) != (mode == "valid") {
			t.Fatal(mode)
		}
	}
	// Simulate a broken front with a valid pinned status listener on a different IP.
	geoRelayIP, geoRelayHost = "127.0.0.1", "example.com"
	defer func() { geoRelayIP = ""; geoRelayHost = ""; geoPin = "" }()
	pin := sha256.Sum256(server.Certificate().Raw)
	geoPin = hex.EncodeToString(pin[:])
	client := http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, DialContext: func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("front offline") }}}
	run = func() error {
		return refreshGeo(path, strings.Replace(server.URL, "127.0.0.1", "front.example.com", 1), geoip.Keys{pub}, client)
	}
	if err := run(); err != nil {
		t.Fatal(err)
	}
	if b, err := geoip.Load(path, geoip.Keys{pub}); err != nil || b.Version != next.Version || b.Grant != old.Grant {
		t.Fatal("new version not installed")
	}
}

func TestUpgrade083ActiveNoSignedCache(t *testing.T) {
	path := filepath.Join(t.TempDir(), "countries.json")
	cfg := Config{Enabled: true, Direct: []string{"ru"}}
	calls := 0
	apply := func(Config) error { calls++; return nil }
	for _, corrupt := range []bool{false, true} {
		if corrupt {
			if err := os.WriteFile(path, []byte("{}"), 0600); err != nil {
				t.Fatal(err)
			}
		}
		if err := refreshExisting(cfg, path, func() bool { return true }, apply); err != nil {
			t.Fatal(err)
		}
		if err := refreshExisting(cfg, path, func() bool { return false }, apply); err == nil {
			t.Fatal("inactive firewall must not report success")
		}
	}
	if calls != 0 {
		t.Fatal("attempted to rebuild legacy rules")
	}
}

func TestOnlyExplicitDenialStopsService(t *testing.T) {
	for _, direct := range [][]string{nil, {"ru"}} {
		for _, result := range []error{nil, geoip.ErrMissing, geoip.ErrInvalid, errors.New("timeout"), errNoAccess} {
			var removed, saved bool
			stopped, err := stopIfExpired(result, Config{Enabled: true, Direct: direct}, func() error { removed = true; return nil }, func(cfg Config) error { saved = removed && !cfg.Enabled; return nil })
			want := result == errNoAccess
			if err != nil || removed != want || saved != want || stopped != want {
				t.Fatal("unexpected service transition")
			}
		}
	}
}
