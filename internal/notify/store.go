package notify

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"

	"github.com/ilkerdemirci53/kusabimaru/internal/report"
	"github.com/ilkerdemirci53/kusabimaru/internal/securefile"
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
var ErrInsecure = securefile.ErrInsecure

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

// Config is kusabi's configuration: the notifiers and the login summary
// settings.
type Config struct {
	Notifiers map[string]Settings `json:"notifiers,omitempty"`
	MOTD      *MOTDSettings       `json:"motd,omitempty"`
}

// MOTDSettings configures the login summary ("kusabi motd install").
type MOTDSettings struct {
	MinSeverity report.Severity `json:"min_severity"`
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
	data, err := securefile.Dir{Path: dir, OwnerUID: s.OwnerUID}.ReadFile(name, maxFileBytes)
	if err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		// The decoder error may quote file content, which can contain secrets.
		return fmt.Errorf("%s is not valid kusabi JSON", filepath.Join(dir, name))
	}
	return nil
}

func (s *Store) writeJSON(dir, name string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return securefile.Dir{Path: dir, OwnerUID: s.OwnerUID}.WriteFile(name, append(data, '\n'))
}
