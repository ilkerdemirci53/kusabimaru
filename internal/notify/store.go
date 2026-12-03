package notify

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
)

// Default locations of the notifier config (holds secrets) and the
// notification state.
const (
	DefaultConfigDir = "/etc/kusabi"
	DefaultStateDir  = "/var/lib/kusabi"

	configFile   = "config.json"
	stateFile    = "state.json"
	maxFileBytes = 1 << 20
)

// ErrInsecure means a config or state file could be read or modified by
// someone other than its owner, so it is not trusted.
var ErrInsecure = errors.New("insecure file permissions")

// Store reads and writes kusabi's config and state files. Directories must
// be 0700 and files 0600, all owned by OwnerUID.
type Store struct {
	ConfigDir string
	StateDir  string
	OwnerUID  int64
}

// DefaultStore returns the root-owned store under /etc and /var/lib.
func DefaultStore() *Store {
	return &Store{ConfigDir: DefaultConfigDir, StateDir: DefaultStateDir, OwnerUID: 0}
}

// ConfigPath is the config file location.
func (s *Store) ConfigPath() string { return filepath.Join(s.ConfigDir, configFile) }

// StatePath is the state file location.
func (s *Store) StatePath() string { return filepath.Join(s.StateDir, stateFile) }

// Config is the notifier configuration.
type Config struct {
	Notifiers map[string]Settings `json:"notifiers,omitempty"`
}

// LoadConfig returns the config, or an empty one when none exists.
func (s *Store) LoadConfig() (*Config, error) {
	cfg := &Config{}
	if err := s.readJSON(s.ConfigDir, configFile, cfg); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return &Config{Notifiers: map[string]Settings{}}, nil
		}
		return nil, err
	}
	if cfg.Notifiers == nil {
		cfg.Notifiers = map[string]Settings{}
	}
	return cfg, nil
}

// SaveConfig atomically replaces the config file.
func (s *Store) SaveConfig(cfg *Config) error {
	return s.writeJSON(s.ConfigDir, configFile, cfg)
}

// State remembers, per notifier, which findings were last reported so only
// changes trigger a message.
type State struct {
	Notifiers map[string]map[string]Entry `json:"notifiers"`
}

// LoadState returns the state, or an empty one when none exists.
func (s *Store) LoadState() (*State, error) {
	st := &State{}
	if err := s.readJSON(s.StateDir, stateFile, st); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	if st.Notifiers == nil {
		st.Notifiers = map[string]map[string]Entry{}
	}
	return st, nil
}

// SaveState atomically replaces the state file.
func (s *Store) SaveState(st *State) error {
	return s.writeJSON(s.StateDir, stateFile, st)
}

func (s *Store) readJSON(dir, name string, v any) error {
	if err := s.checkDir(dir); err != nil {
		return err
	}
	path := filepath.Join(dir, name)
	f, err := openNoFollow(path)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", path)
	}
	if err := s.checkSecure(path, fi, 0o600); err != nil {
		return err
	}
	data, err := io.ReadAll(io.LimitReader(f, maxFileBytes+1))
	if err != nil {
		return fmt.Errorf("read %s: %w", path, err)
	}
	if len(data) > maxFileBytes {
		return fmt.Errorf("%s is larger than %d bytes", path, maxFileBytes)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		// The decoder error may quote file content, which can contain secrets.
		return fmt.Errorf("%s is not valid kusabi JSON", path)
	}
	return nil
}

func (s *Store) checkDir(dir string) error {
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("%s is not a directory", dir)
	}
	return s.checkSecure(dir, fi, 0o700)
}

// checkSecure rejects files writable or readable by group/others and files
// not owned by the expected user. want is only used in the error message.
func (s *Store) checkSecure(path string, fi fs.FileInfo, want fs.FileMode) error {
	if perm := fi.Mode().Perm(); perm&0o077 != 0 {
		return fmt.Errorf("%w: %s has mode %04o, want %04o (fix with: chmod %o %s)", ErrInsecure, path, perm, want, want, path)
	}
	uid, ok := ownerUID(fi)
	if !ok {
		return fmt.Errorf("%w: cannot determine the owner of %s", ErrInsecure, path)
	}
	if uid != s.OwnerUID {
		return fmt.Errorf("%w: %s is owned by uid %d, want %d", ErrInsecure, path, uid, s.OwnerUID)
	}
	return nil
}

// writeJSON writes atomically: a 0600 temp file in the same directory is
// synced and renamed over the target, so readers never see a partial file.
func (s *Store) writeJSON(dir, name string, v any) (err error) {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("%s is not a directory", dir)
	}
	if uid, ok := ownerUID(fi); !ok || uid != s.OwnerUID {
		return fmt.Errorf("%w: %s is not owned by uid %d", ErrInsecure, dir, s.OwnerUID)
	}
	// #nosec G302 -- a directory needs the execute bit; 0700 is owner-only.
	if err := os.Chmod(dir, 0o700); err != nil {
		return err
	}

	tmp, err := os.CreateTemp(dir, "."+name+".*.tmp")
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmp.Name())
		}
	}()
	if err = tmp.Chmod(0o600); err != nil {
		return err
	}
	if _, err = tmp.Write(append(data, '\n')); err != nil {
		return err
	}
	if err = tmp.Sync(); err != nil {
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	if err = os.Rename(tmp.Name(), filepath.Join(dir, name)); err != nil {
		return err
	}
	return syncDir(dir)
}

func syncDir(dir string) error {
	d, err := os.Open(filepath.Clean(dir))
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	return d.Sync()
}
