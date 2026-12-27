package license

import (
	"context"
	"errors"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/trustovyi/system-kill-switch/geoip"
)

// Session owns the cached license and exposes only the data the window needs.
type Session struct {
	geoVersion string
	mu         sync.Mutex
	client     Client
	store      Store
	state      State
}

type View struct {
	GeoVersion  string
	EndpointIPs []string
	Account     Account
	Settings    Settings
	Preferences Preferences
}

func NewSession(client Client, store Store) (*Session, error) {
	state, err := store.Load()
	if err == nil && state.migrateAddresses(client) {
		err = store.Save(state)
	}
	s := &Session{client: client, store: store, state: state}
	s.geoVersion = s.cachedVersion()
	return s, err
}

// Unlinking clears the license response but keeps preferences. Wait for
// the managed list before classifying legacy entries, even across restarts.
func (state *State) migrateAddresses(client Client) bool {
	if state.AddressesMigrated || state.Response.Token == "" || len(state.Response.Settings.Allow) == 0 {
		return false
	}
	managed := state.managed(client)
	own := state.Preferences.OwnAddresses
	state.Preferences.OwnAddresses = slices.DeleteFunc(own, func(v string) bool { return managed[addressKey(v)] })
	state.AddressesMigrated = true
	return true
}

func (s *Session) View() View {
	s.mu.Lock()
	defer s.mu.Unlock()
	view := View{
		GeoVersion:  s.geoVersion,
		EndpointIPs: s.client.allowedCachedEndpoints(s.state.EndpointIPs),
		Account:     s.state.Response.Account,
		Settings:    s.state.Response.Settings,
		Preferences: s.state.Preferences,
	}
	if !s.state.AddressesMigrated && len(s.state.Preferences.OwnAddresses) > 0 {
		// Keep an incomplete legacy profile unavailable until refresh.
		view.Preferences.OwnAddresses = nil
		view.Account.Status = ""
	}
	_, err := s.client.Accept(s.state.Response, time.Now())
	if err != nil {
		view.Account.Status = ""
		view.Settings = Settings{}
	}
	if len(s.client.routes) > 0 {
		view.EndpointIPs = validRoutes(activeRoutes(s.state.Response.Settings.FrontIPs, s.client.routes), s.client.backups)
	}
	return view
}

func (s *Session) response() Response {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state.Response
}

// ResolveEndpoint keeps the last successful lookup for offline operation.
func (s *Session) ResolveEndpoint(ctx context.Context) []string {
	ips := s.client.ResolveEndpoint(ctx)
	if len(ips) == 0 {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !slices.Equal(s.state.EndpointIPs, ips) {
		s.state.EndpointIPs = ips
		if s.state.Response.Token != "" {
			_ = s.store.Save(s.state) // The next confirmed license response also persists these addresses.
		}
	}
	return ips
}

func (s *Session) Activate(ctx context.Context, key string) (bool, error) {
	s.mu.Lock()
	client := s.client
	s.mu.Unlock()
	// A new binding needs a fresh read grant even when country data is unchanged.
	response, err := client.Activate(ctx, key)
	if err != nil {
		return false, err
	}
	return true, s.install(response)
}

func (s *Session) CanRefresh() bool {
	return s.refreshable(s.response())
}

func (s *Session) refreshable(response Response) bool {
	// The server may renew an authentic token after the offline deadline.
	_, err := s.client.Accept(response, time.Now())
	return err == nil || errors.Is(err, ErrExpired)
}

func (s *Session) Refresh(ctx context.Context) (bool, error) {
	current := s.response()
	if !s.refreshable(current) {
		return false, nil
	}
	client := s.client
	client.geoVersion = s.cachedVersion()
	if len(client.routes) > 0 {
		client.routes = activeRoutes(current.Settings.FrontIPs, client.routes)
	}
	response, err := client.Status(ctx, current.Token)
	switch {
	case errors.Is(err, ErrRevoked):
		if clearErr := s.clear(); clearErr != nil {
			return false, clearErr
		}
		return false, err
	case err != nil:
		return false, err
	default:
		return true, s.install(response)
	}
}

func (s *Session) Deactivate(ctx context.Context) error {
	current := s.response()
	if _, err := s.client.Accept(current, time.Now()); err != nil {
		return err
	}
	if err := s.client.Deactivate(ctx, current.Token); err != nil && !errors.Is(err, ErrRevoked) {
		return err
	}
	return s.clear()
}

func (s *Session) install(response Response) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if response.Geo != nil {
		if response.Geo.Data != "" {
			if err := response.Geo.Save(s.GeoPath(), s.client.keys); err != nil {
				return ErrStorage
			}
		} else if s.cachedVersion() != response.Geo.Version {
			return geoip.ErrMissing
		}
		s.geoVersion = response.Geo.Version
		response.Geo = nil
	}
	s.state.Response = response
	s.state.migrateAddresses(s.client)
	return s.store.Save(s.state)
}

func (s *Session) clear() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.state.Response = Response{Account: Account{ManageURL: s.state.Response.Account.ManageURL}}
	if err := s.store.Save(s.state); err != nil {
		_ = s.store.Remove() // Invalidate the old cache if writing its replacement fails.
		return err
	}
	return nil
}

func (s *Session) SavePreferences(prefs Preferences) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := s.state
	if !next.AddressesMigrated && prefs.OwnAddresses == nil {
		prefs.OwnAddresses = next.Preferences.OwnAddresses
	}
	prefs.OwnAddresses = slices.Clone(prefs.OwnAddresses)
	next.Preferences = prefs
	if err := s.store.Save(next); err != nil {
		return err
	}
	s.state = next
	return nil
}

func (s *Session) Device() Device {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.client.device
}

// SetAppVersion: the program file can answer later than the window opens.
func (s *Session) SetAppVersion(version string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.client.device.AppVersion = version
}
func (s *Session) GeoPath() string {
	if s.store.path == "" {
		return ""
	}
	return filepath.Join(filepath.Dir(s.store.path), "countries.json")
}
func (s *Session) cachedVersion() string {
	b, err := geoip.Load(s.GeoPath(), s.client.keys)
	if err != nil {
		return ""
	}
	return b.Version
}

func addressKey(v string) string {
	v = strings.TrimSpace(v)
	if ip, err := netip.ParseAddr(v); err == nil {
		return ip.Unmap().String()
	}
	if p, err := netip.ParsePrefix(v); err == nil {
		return p.Masked().String()
	}
	return strings.ToLower(strings.TrimSuffix(v, "."))
}

func (state State) managed(client Client) map[string]bool {
	m := map[string]bool{}
	var active []string
	if len(client.routes) > 0 {
		active = validRoutes(activeRoutes(state.Response.Settings.FrontIPs, client.routes), client.backups)
	}
	for _, list := range [][]string{state.Response.Settings.Allow, state.EndpointIPs, active} {
		for _, v := range list {
			m[addressKey(v)] = true
		}
	}
	return m
}

// PublicLookup excludes managed endpoints even when a custom name resolves to one.
func (s *Session) PublicLookup(ips []string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	managed := s.state.managed(s.client)
	return slices.DeleteFunc(slices.Clone(ips), func(ip string) bool { return managed[addressKey(ip)] })
}
