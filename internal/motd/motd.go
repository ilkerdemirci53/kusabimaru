// Package motd keeps an optional login summary. "kusabi scan --notify" (the
// timer) writes a short summary file; a static update-motd script prints it
// at login. Nothing is ever scanned at login.
package motd

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/ilkerdemirci53/kusabimaru/internal/modules/kernel"
	"github.com/ilkerdemirci53/kusabimaru/internal/report"
	"github.com/ilkerdemirci53/kusabimaru/internal/securefile"
)

// Default locations (Ubuntu and Debian run /etc/update-motd.d/* at login).
const (
	DefaultScriptDir = "/etc/update-motd.d"
	DefaultStateDir  = "/var/lib/kusabi"
	ScriptName       = "60-kusabi"
	SummaryName      = "motd"
	StaleName        = "motd.stale"
	// StaleAfter is when the login summary is replaced by a stale notice.
	StaleAfter = 48 * time.Hour
)

// Store is where the login script and summary live.
type Store struct {
	ScriptDir string
	StateDir  string
	OwnerUID  int64
}

// DefaultStore returns the root-owned system locations.
func DefaultStore() *Store {
	return &Store{ScriptDir: DefaultScriptDir, StateDir: DefaultStateDir, OwnerUID: 0}
}

// ScriptPath is the update-motd script.
func (s *Store) ScriptPath() string { return filepath.Join(s.ScriptDir, ScriptName) }

// SummaryPath is the summary written by scan --notify.
func (s *Store) SummaryPath() string { return filepath.Join(s.StateDir, SummaryName) }

// safePath keeps paths baked into the script free of anything a shell
// would interpret.
var safePath = regexp.MustCompile(`^/[A-Za-z0-9._/-]+$`)

// Script is the login script. It expands no variables and runs only find and
// cat with fixed arguments: find prints the summary while it is younger than
// StaleAfter and the stale notice afterwards. find does not follow symlinks,
// so a symlinked summary is never printed.
func (s *Store) Script() (string, error) {
	if !safePath.MatchString(s.StateDir) || strings.Contains(s.StateDir, "..") {
		return "", fmt.Errorf("unsafe path for the login script: %q", s.StateDir)
	}
	summary, stale := s.SummaryPath(), filepath.Join(s.StateDir, StaleName)
	minutes := int(StaleAfter / time.Minute)
	return fmt.Sprintf(`#!/bin/sh
# Installed by "kusabi motd install"; remove with "sudo kusabi motd remove".
# Prints the summary written by "kusabi scan --notify". It never scans.
/usr/bin/find %[1]s -maxdepth 0 -type f -mmin -%[3]d -exec /bin/cat %[1]s ';' 2>/dev/null
/usr/bin/find %[1]s -maxdepth 0 -type f ! -mmin -%[3]d -exec /bin/cat %[2]s ';' 2>/dev/null
exit 0
`, summary, stale, minutes), nil
}

// Installed reports whether the login script is in place.
func (s *Store) Installed() bool {
	fi, err := os.Lstat(s.ScriptPath())
	return err == nil && fi.Mode().IsRegular()
}

// Install writes the login script (0755). The summary appears after the
// next "kusabi scan --notify".
func (s *Store) Install() error {
	script, err := s.Script()
	if err != nil {
		return err
	}
	if _, err := os.Stat(s.ScriptDir); errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("%s does not exist: login summaries need update-motd (Ubuntu, Debian)", s.ScriptDir)
	}
	dir := securefile.Dir{Path: s.ScriptDir, OwnerUID: s.OwnerUID}
	return dir.WriteAtomic(ScriptName, []byte(script), 0o755)
}

// Remove deletes the script and the summary files. It reports whether the
// script existed.
func (s *Store) Remove() (bool, error) {
	err := os.Remove(s.ScriptPath())
	existed := err == nil
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return false, err
	}
	var errs []error
	for _, name := range []string{SummaryName, StaleName} {
		if err := os.Remove(filepath.Join(s.StateDir, name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	return existed, errors.Join(errs...)
}

// Write stores the summary of findings at or above minSeverity and the stale
// notice shown once the summary is older than StaleAfter. Both are 0644 and
// replaced atomically.
func (s *Store) Write(findings []report.Finding, minSeverity report.Severity, now time.Time) error {
	dir := securefile.Dir{Path: s.StateDir, OwnerUID: s.OwnerUID}
	if err := dir.WriteFileMode(StaleName, []byte(Stale(now)), 0o644); err != nil {
		return err
	}
	return dir.WriteFileMode(SummaryName, []byte(Summary(findings, minSeverity)), 0o644)
}

// DefaultMinSeverity is the lowest severity the summary counts unless
// "kusabi motd install --min-severity" chose another.
const DefaultMinSeverity = report.SeverityMedium

const runHint = "  Run: sudo kusabi scan\n"

// Summary is at most two lines, or empty when no open finding reaches
// minSeverity. Accepted and info findings are never counted.
func Summary(findings []report.Finding, minSeverity report.Severity) string {
	counts := map[report.Severity]int{}
	reboot := ""
	for _, f := range findings {
		if f.Accepted != nil || f.Severity == report.SeverityInfo || f.Severity < minSeverity {
			continue
		}
		counts[f.Severity]++
		if f.Rule == kernel.RuleRebootRequired && reboot == "" {
			reboot = rebootText(f.Summary)
		}
	}
	var parts []string
	for sev := report.SeverityCritical; sev > report.SeverityInfo; sev-- {
		if n := counts[sev]; n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n, sev))
		}
	}
	if len(parts) == 0 {
		return ""
	}
	line := "⚔ kusabi: " + strings.Join(parts, ", ")
	if reboot != "" {
		line += " · " + reboot
	}
	return report.Sanitize(line) + "\n" + runHint
}

// rebootText is "reboot required (kernel 6.8.0-45, waiting 19 days)".
func rebootText(s report.Summary) string {
	var details []string
	if _, newest, ok := strings.Cut(s.Source, "→"); ok {
		details = append(details, "kernel "+strings.TrimSpace(newest))
	}
	if s.Location != "" {
		details = append(details, s.Location)
	}
	if len(details) == 0 {
		return "reboot required"
	}
	return "reboot required (" + strings.Join(details, ", ") + ")"
}

// Stale is the notice printed instead of an outdated summary.
func Stale(lastScan time.Time) string {
	return "⚔ kusabi summary is stale (last scan: " + lastScan.UTC().Format("2006-01-02 15:04 UTC") + ")\n" + runHint
}
