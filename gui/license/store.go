package license

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
)

var ErrStorage = errors.New("Не удалось сохранить настройки System Kill Switch")

type Preferences struct {
	DisableRU    bool     `json:"disable_ru,omitempty"`
	OwnAddresses []string `json:"own_addresses"`
	LANOverride  *bool    `json:"lan_override,omitempty"`
}

type State struct {
	AddressesMigrated bool        `json:"addresses_migrated,omitempty"`
	EndpointIPs       []string    `json:"endpoint_ips,omitempty"`
	Response          Response    `json:"response"`
	Preferences       Preferences `json:"preferences"`
}

type Store struct{ path string }

func UserStore() Store {
	dir, err := os.UserConfigDir()
	if err != nil {
		return Store{}
	}
	newDir := filepath.Join(dir, "system-kill-switch")
	migrateLegacyUserDir(newDir, filepath.Join(dir, "vpnlock"))
	return NewStore(filepath.Join(newDir, "license.json"))
}

// migrateLegacyUserDir copies license.json and countries.json from the legacy
// vpnlock user config directory once, preserving device binding and preferences.
func migrateLegacyUserDir(newDir, legacyDir string) {
	if newDir == "" || legacyDir == "" {
		return
	}
	dstLicense := filepath.Join(newDir, "license.json")
	if _, err := os.Stat(dstLicense); err == nil {
		return
	}
	srcLicense := filepath.Join(legacyDir, "license.json")
	if st, err := os.Lstat(srcLicense); err != nil || !st.Mode().IsRegular() {
		return
	}
	if os.MkdirAll(newDir, 0o700) != nil {
		return
	}
	copyPrivateFile(srcLicense, dstLicense)
	srcGeo := filepath.Join(legacyDir, "countries.json")
	dstGeo := filepath.Join(newDir, "countries.json")
	if _, err := os.Stat(dstGeo); os.IsNotExist(err) {
		if st, err := os.Lstat(srcGeo); err == nil && st.Mode().IsRegular() {
			copyPrivateFile(srcGeo, dstGeo)
		}
	}
}

func copyPrivateFile(src, dst string) {
	data, err := os.ReadFile(src)
	if err != nil {
		return
	}
	f, err := os.CreateTemp(filepath.Dir(dst), ".migrate-*")
	if err != nil {
		return
	}
	defer os.Remove(f.Name())
	_, writeErr := f.Write(data)
	chmodErr := f.Chmod(0o600)
	syncErr := f.Sync()
	closeErr := f.Close()
	if writeErr != nil || chmodErr != nil || syncErr != nil || closeErr != nil {
		return
	}
	_ = os.Rename(f.Name(), dst)
}

func NewStore(path string) Store { return Store{path: path} }

func (s Store) Load() (State, error) {
	var state State
	if s.path == "" {
		return state, ErrStorage
	}
	data, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return state, nil
	}
	if err != nil || json.Unmarshal(data, &state) != nil {
		return State{}, ErrStorage
	}
	return state, nil
}

func (s Store) Save(state State) error {
	if s.path == "" {
		return ErrStorage
	}
	data, err := json.Marshal(state)
	if err != nil {
		return ErrStorage
	}
	dir := filepath.Dir(s.path)
	if os.MkdirAll(dir, 0o700) != nil {
		return ErrStorage
	}
	f, err := os.CreateTemp(dir, ".license-*")
	if err != nil {
		return ErrStorage
	}
	defer os.Remove(f.Name())
	_, writeErr := f.Write(data)
	syncErr := f.Sync()
	closeErr := f.Close()
	if writeErr != nil || syncErr != nil || closeErr != nil || os.Rename(f.Name(), s.path) != nil {
		return ErrStorage
	}
	return nil
}

func (s Store) Remove() error {
	if s.path == "" {
		return ErrStorage
	}
	if err := os.Remove(s.path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return ErrStorage
	}
	return nil
}
