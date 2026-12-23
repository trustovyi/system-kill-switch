package license_test

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/trustovyi/system-kill-switch/geoip"
	"github.com/trustovyi/system-kill-switch/gui/license"
	"github.com/trustovyi/system-kill-switch/internal/identity"
)

// Runs against a local copy of the server that holds the real signing keys, one port per key.
// SKS_COPY is the directory with the activation key; the verified country file is left there for the core test.
func TestServerCopyKeyChange(t *testing.T) {
	dir := os.Getenv("SKS_COPY")
	if dir == "" {
		t.Skip("requires a local copy of the server")
	}
	raw, err := os.ReadFile(filepath.Join(dir, "activation"))
	if err != nil {
		t.Fatal(err)
	}
	key, ctx, port := strings.TrimSpace(string(raw)), context.Background(), "9443"
	transport := &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, "127.0.0.1:"+port)
		}}
	device := license.Device{ID: identity.ID(), Name: "copy", OS: "darwin", AppVersion: "1.0.3"}
	session, err := license.NewSession(license.NewClient("https://api.example.com", geoip.ServerKeys(), device, transport),
		license.NewStore(filepath.Join(dir, "license.json")))
	if err != nil {
		t.Fatal(err)
	}
	check := func(step string, want error, err error) {
		t.Helper()
		if !errors.Is(err, want) {
			t.Fatalf("%s: got %v, want %v", step, err, want)
		}
		t.Logf("%s: %v (as expected)", step, err)
	}
	port = "9445"
	_, err = session.Activate(ctx, key)
	check("activation, server with a stranger's key", license.ErrToken, err)
	port = "9443"
	_, err = session.Activate(ctx, key)
	check("activation, main key", nil, err)
	_, err = session.Refresh(ctx)
	check("renewal, main key", nil, err)
	copyFile(t, session.GeoPath(), filepath.Join(dir, "main.json"))
	port = "9444"
	if !session.CanRefresh() || session.View().Account.Status != license.Active {
		t.Fatal("a cached activation of the main key must stay valid offline")
	}
	_, err = session.Refresh(ctx)
	check("renewal after the server moved to the spare key", license.ErrRevoked, err)
	_, err = session.Activate(ctx, key)
	check("activation, spare key", nil, err)
	_, err = session.Refresh(ctx)
	check("renewal, spare key", nil, err)
	copyFile(t, session.GeoPath(), filepath.Join(dir, "spare.json"))
	check("unlinking, spare key", nil, session.Deactivate(ctx))
	time.Sleep(1100 * time.Millisecond) // the server refuses a new link within the same second
	_, err = session.Activate(ctx, key)
	check("activation again, spare key", nil, err)
	copyFile(t, session.GeoPath(), filepath.Join(dir, "spare.json"))
}

func copyFile(t *testing.T, src, dst string) {
	t.Helper()
	data, err := os.ReadFile(src)
	if err == nil {
		err = os.WriteFile(dst, data, 0600)
	}
	if err != nil {
		t.Fatal(err)
	}
}
