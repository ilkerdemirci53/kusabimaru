package notify

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"sort"
	"strings"

	"github.com/ilkerdemirci53/kusabimaru/internal/report"
)

// Entry is a finding as remembered in the state file.
type Entry struct {
	Module   string          `json:"module"`
	Rule     string          `json:"rule"`
	Severity report.Severity `json:"severity"`
	Title    string          `json:"title"`
	Resource string          `json:"resource"`
	// Short form for messages about resolved findings (Finding.Summary).
	Key    string `json:"key,omitempty"`
	Name   string `json:"name,omitempty"`
	Source string `json:"source,omitempty"`
}

func newEntry(f report.Finding) Entry {
	return Entry{Module: f.Module, Rule: f.Rule, Severity: f.Severity, Title: f.Title, Resource: f.Resource,
		Key: f.Summary.Key, Name: f.Summary.Name, Source: f.Summary.Source}
}

func (e Entry) finding() report.Finding {
	return report.Finding{Module: e.Module, Rule: e.Rule, Severity: e.Severity, Title: e.Title, Resource: e.Resource,
		Summary: report.Summary{Key: e.Key, Name: e.Name, Source: e.Source}}
}

// Fingerprint identifies a finding across runs by its rule and resource, so
// wording changes in titles do not cause repeated messages.
func Fingerprint(f report.Finding) string {
	sum := sha256.Sum256([]byte(f.Rule + "\x00" + f.Resource))
	return hex.EncodeToString(sum[:])
}

// DispatchOptions describes one scan to notify about.
type DispatchOptions struct {
	Findings  []report.Finding
	Threshold report.Severity
	// Complete is false when a module failed; then missing findings are not
	// treated as resolved, since they may simply not have been checked.
	Complete bool
	Hostname string
}

// Outcome is what one configured notifier did in a run.
type Outcome struct {
	Notifier      string
	Sent          bool
	New, Resolved int
	// Err is the delivery failure, secrets already redacted.
	Err error
}

// String is the one-line log entry, e.g. "slack: sent (1 new, 0 resolved)".
func (o Outcome) String() string {
	switch {
	case o.Err != nil:
		msg := strings.TrimPrefix(o.Err.Error(), o.Notifier+": ")
		return fmt.Sprintf("%s: failed (%s)", o.Notifier, report.Sanitize(msg))
	case o.Sent:
		return fmt.Sprintf("%s: sent (%d new, %d resolved)", o.Notifier, o.New, o.Resolved)
	default:
		return o.Notifier + ": nothing new"
	}
}

// Dispatch sends new and resolved findings at or above the threshold to
// every configured notifier, once per change, and returns one outcome per
// configured notifier. The returned errors are other warnings for the user
// (unusable files, unknown notifiers); none of it means the scan failed.
func Dispatch(ctx context.Context, store *Store, providers []Provider, client *http.Client, opts DispatchOptions) ([]Outcome, []error) {
	cfg, err := store.LoadConfig()
	if err != nil {
		return nil, []error{fmt.Errorf("not sending notifications: %w", err)}
	}
	if len(cfg.Notifiers) == 0 {
		return nil, nil
	}
	state, err := store.LoadState()
	if err != nil {
		return nil, []error{fmt.Errorf("not sending notifications: %w", err)}
	}

	current := map[string]Entry{}
	present := map[string]bool{}
	var currentFindings []report.Finding
	for _, f := range opts.Findings {
		present[Fingerprint(f)] = true
		// Accepted findings count as present, so accepting one does not send a
		// "resolved" message, but they are left out of the state: once the
		// acceptance expires they are reported as new.
		if f.Accepted != nil || f.Severity < opts.Threshold {
			continue
		}
		fp := Fingerprint(f)
		if _, dup := current[fp]; dup {
			continue
		}
		current[fp] = newEntry(f)
		currentFindings = append(currentFindings, f)
	}

	var warnings []error
	var outcomes []Outcome
	known := map[string]bool{}
	changed := false
	for _, p := range providers {
		name := p.Name()
		known[name] = true
		settings, ok := cfg.Notifiers[name]
		if !ok {
			continue
		}
		secrets := secretValues(p, settings)

		prev := state.Notifiers[name]
		added, resolved := diff(prev, present, currentFindings, opts.Complete)
		if len(added) == 0 && len(resolved) == 0 {
			outcomes = append(outcomes, Outcome{Notifier: name})
			// Nothing to send, but findings that were accepted or dropped
			// below the threshold are forgotten, so they are reported again
			// if they come back.
			if opts.Complete && len(prev) != len(current) {
				state.Notifiers[name] = maps.Clone(current)
				changed = true
			}
			continue
		}
		o := Outcome{Notifier: name, New: len(added), Resolved: len(resolved)}
		n, err := p.New(settings, client)
		if err != nil {
			o.Err = Redact(fmt.Errorf("invalid configuration: %w", err), secrets...)
			outcomes = append(outcomes, o)
			continue
		}
		r := Report{Hostname: opts.Hostname, Threshold: opts.Threshold, New: added, Resolved: resolved}
		if err := n.Send(ctx, r); err != nil {
			o.Err = Redact(err, secrets...)
			outcomes = append(outcomes, o)
			continue
		}
		o.Sent = true
		outcomes = append(outcomes, o)

		next := make(map[string]Entry, len(current))
		for fp, e := range current {
			next[fp] = e
		}
		if !opts.Complete {
			for fp, e := range prev {
				next[fp] = e
			}
		}
		state.Notifiers[name] = next
		changed = true
	}

	var unknown []string
	for name := range cfg.Notifiers {
		if !known[name] {
			unknown = append(unknown, name)
		}
	}
	sort.Strings(unknown)
	for _, name := range unknown {
		warnings = append(warnings, fmt.Errorf("ignoring unknown notifier %q in %s", report.Sanitize(name), store.ConfigPath()))
	}

	if changed {
		if err := store.SaveState(state); err != nil {
			warnings = append(warnings, fmt.Errorf("could not save notification state: %w", err))
		}
	}
	return outcomes, warnings
}

// diff compares the previous notification with this scan. A finding is only
// resolved when it is gone entirely; one that merely dropped below the
// threshold (or a raised --notify-on) is forgotten silently.
func diff(prev map[string]Entry, present map[string]bool, currentFindings []report.Finding, complete bool) (added, resolved []report.Finding) {
	for _, f := range currentFindings {
		if _, seen := prev[Fingerprint(f)]; !seen {
			added = append(added, f)
		}
	}
	if complete {
		for fp, e := range prev {
			if !present[fp] {
				resolved = append(resolved, e.finding())
			}
		}
	}
	report.Sort(added)
	report.Sort(resolved)
	return added, resolved
}

// Configure validates settings, sends a test message and saves the settings
// only if the message was delivered. It is shared by every command that sets
// up a notifier.
func Configure(ctx context.Context, store *Store, p Provider, settings Settings, client *http.Client, hostname string) error {
	secrets := secretValues(p, settings)
	n, err := p.New(settings, client)
	if err != nil {
		return Redact(err, secrets...)
	}
	if err := n.Send(ctx, Report{Hostname: hostname, Test: true}); err != nil {
		return Redact(fmt.Errorf("test message failed, nothing was saved: %w", err), secrets...)
	}
	cfg, err := store.LoadConfig()
	if err != nil {
		return err
	}
	cfg.Notifiers[p.Name()] = settings
	if err := store.SaveConfig(cfg); err != nil {
		return Redact(err, secrets...)
	}
	return forget(store, p.Name())
}

// forget drops a notifier's remembered findings so a newly configured
// notifier reports every open finding once.
func forget(store *Store, name string) error {
	st, err := store.LoadState()
	if err != nil {
		return err
	}
	if _, ok := st.Notifiers[name]; !ok {
		return nil
	}
	delete(st.Notifiers, name)
	return store.SaveState(st)
}

// Remove deletes a notifier from the config. It reports whether it was
// configured.
func Remove(store *Store, name string) (bool, error) {
	cfg, err := store.LoadConfig()
	if err != nil {
		return false, err
	}
	if _, ok := cfg.Notifiers[name]; !ok {
		return false, nil
	}
	delete(cfg.Notifiers, name)
	if err := store.SaveConfig(cfg); err != nil {
		return true, err
	}
	return true, forget(store, name)
}

// SetMOTD stores the login summary settings; nil removes them. Notifier
// settings are kept.
func SetMOTD(store *Store, m *MOTDSettings) error {
	cfg, err := store.LoadConfig()
	if err != nil {
		return err
	}
	if cfg.MOTD == nil && m == nil {
		return nil
	}
	cfg.MOTD = m
	return store.SaveConfig(cfg)
}

// Configured returns the names of configured providers, never their settings.
func Configured(store *Store, providers []Provider) ([]string, error) {
	cfg, err := store.LoadConfig()
	if err != nil {
		return nil, err
	}
	var names []string
	for _, p := range providers {
		if _, ok := cfg.Notifiers[p.Name()]; ok {
			names = append(names, p.Name())
		}
	}
	return slices.Clip(names), nil
}
