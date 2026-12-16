// Package store persists the viewer's identity key and pairings.
//
// On Windows the whole state is encrypted with DPAPI (bound to the current
// Windows user, no admin rights needed). Elsewhere the file is created with
// mode 0600 inside a 0700 directory.
package store

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

const magic = "SBST1\n"

// Device is a paired iPhone.
type Device struct {
	Name      string    `json:"name"`
	PublicKey [32]byte  `json:"publicKey"`
	Room      [32]byte  `json:"room"`
	PairedAt  time.Time `json:"pairedAt"`
}

// State is everything the viewer persists.
type State struct {
	IdentityPrivate []byte   `json:"identity"`
	PCName          string   `json:"pcName"`
	Relay           string   `json:"relay"`
	Token           string   `json:"token"`
	Devices         []Device `json:"devices"`
}

func (s *State) validate() error {
	if len(s.IdentityPrivate) != 32 {
		return errors.New("store: identity key must be 32 bytes")
	}
	return nil
}

// DefaultPath returns the per-user state file location.
func DefaultPath() (string, error) {
	base := os.Getenv("LOCALAPPDATA") // Windows: non-roaming profile
	if base == "" {
		var err error
		if base, err = os.UserConfigDir(); err != nil {
			return "", err
		}
	}
	return filepath.Join(base, "ScreenBridge", "state.bin"), nil
}

// Load reads and decrypts the state. A missing file yields an error for
// which os.IsNotExist is true.
func Load(path string) (*State, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	body, ok := bytes.CutPrefix(raw, []byte(magic))
	if !ok {
		return nil, errors.New("store: not a ScreenBridge state file")
	}
	plain, err := unprotect(body)
	if err != nil {
		return nil, fmt.Errorf("store: cannot decrypt state: %w", err)
	}
	var s State
	if err := json.Unmarshal(plain, &s); err != nil {
		return nil, fmt.Errorf("store: corrupt state: %w", err)
	}
	if err := s.validate(); err != nil {
		return nil, err
	}
	return &s, nil
}

// Save encrypts and atomically replaces the state file.
func Save(path string, s *State) error {
	if err := s.validate(); err != nil {
		return err
	}
	plain, err := json.Marshal(s)
	if err != nil {
		return err
	}
	body, err := protect(plain)
	if err != nil {
		return fmt.Errorf("store: cannot encrypt state: %w", err)
	}
	dir := filepath.Dir(path)
	if _, err := os.Stat(dir); os.IsNotExist(err) {
		// Only a directory we create ourselves is made private; an existing
		// one (e.g. the home directory for -state ~/x) keeps its mode.
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	tmp, err := os.CreateTemp(dir, ".state-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // no-op after a successful rename
	if err := tmp.Chmod(0o600); err != nil && !isWindows {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(append([]byte(magic), body...)); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
