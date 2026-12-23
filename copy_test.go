package main

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/trustovyi/system-kill-switch/geoip"
)

// The privileged core against the same local copy as gui/license/copy_test.go, which must run first.
func TestServerCopyCore(t *testing.T) {
	dir := os.Getenv("SKS_COPY")
	if dir == "" {
		t.Skip("requires a local copy of the server")
	}
	client := http.Client{Transport: insecure()}
	balance := func(kop string) {
		res, err := client.Post("https://127.0.0.1:9444/test/balance", "application/json", strings.NewReader(`{"kop":`+kop+`}`))
		if err != nil || res.StatusCode != 200 {
			t.Fatal("cannot change the copy's balance")
		}
		res.Body.Close()
	}
	path := filepath.Join(dir, "spare.json")
	if err := refreshGeo(path, "https://127.0.0.1:9444", geoip.ServerKeys(), client); err != nil {
		t.Fatalf("spare key refresh: %v", err)
	}
	// Rules saved under the main key stay usable when the server moves to the spare one.
	if _, err := geoip.Load(filepath.Join(dir, "main.json"), geoip.ServerKeys()); err != nil {
		t.Fatalf("saved list of the main key: %v", err)
	}
	if err := refreshGeo(filepath.Join(dir, "main.json"), "https://127.0.0.1:9444", geoip.ServerKeys(), client); !errors.Is(err, geoip.ErrInvalid) {
		t.Fatalf("an old grant must not turn protection off: %v", err)
	}
	balance("0")
	defer balance("9200")
	if err := refreshGeo(path, "https://127.0.0.1:9444", geoip.ServerKeys(), client); err != errNoAccess {
		t.Fatalf("end of access signed by the spare key: %v", err)
	}
}
