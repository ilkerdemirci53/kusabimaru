package notify

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ilkerdemirci53/kusabimaru/internal/report"
)

const hookURL = "https://hooks.example.invalid/services/T000/B000/SECRETSECRET"

func testStore(t *testing.T) *Store {
	t.Helper()
	base := t.TempDir()
	return &Store{
		ConfigDir: filepath.Join(base, "etc", "kusabi"),
		StateDir:  filepath.Join(base, "var", "lib", "kusabi"),
		OwnerUID:  int64(os.Getuid()),
	}
}

// fakeProvider records sent reports; its errors deliberately contain the
// hookURL to prove redaction.
type fakeProvider struct {
	sent    *[]Report
	sendErr bool
}

func (fakeProvider) Name() string        { return "fake" }
func (fakeProvider) Description() string { return "fake" }
func (fakeProvider) Fields() []Field {
	return []Field{{Key: "url", Prompt: "URL", Secret: true}}
}

func (p fakeProvider) New(s Settings, _ *http.Client) (Notifier, error) {
	if !strings.HasPrefix(s["url"], "https://") {
		return nil, fmt.Errorf("bad url %s", s["url"])
	}
	return fakeNotifier{p: p, url: s["url"]}, nil
}

type fakeNotifier struct {
	p   fakeProvider
	url string
}

func (fakeNotifier) Name() string { return "fake" }
func (n fakeNotifier) Send(_ context.Context, r Report) error {
	if n.p.sendErr {
		return fmt.Errorf("post %s: connection refused", n.url)
	}
	*n.p.sent = append(*n.p.sent, r)
	return nil
}

func finding(rule, resource string, sev report.Severity) report.Finding {
	return report.Finding{Module: "ports", Rule: rule, Resource: resource, Severity: sev, Title: rule + " on " + resource}
}

func TestStoreRoundTripAndPermissions(t *testing.T) {
	s := testStore(t)
	cfg, err := s.LoadConfig()
	if err != nil || len(cfg.Notifiers) != 0 {
		t.Fatalf("missing config should be empty: %v %v", cfg, err)
	}
	cfg.Notifiers["fake"] = Settings{"url": hookURL}
	if err := s.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]fs.FileMode{s.ConfigDir: 0o700, s.ConfigPath(): 0o600} {
		fi, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != want {
			t.Errorf("%s mode = %04o, want %04o", path, fi.Mode().Perm(), want)
		}
	}
	got, err := s.LoadConfig()
	if err != nil || got.Notifiers["fake"]["url"] != hookURL {
		t.Fatalf("round trip: %v %v", got, err)
	}
	leftovers, _ := filepath.Glob(filepath.Join(s.ConfigDir, ".*.tmp"))
	if len(leftovers) != 0 {
		t.Fatalf("temp files left behind: %v", leftovers)
	}
}

func TestStoreRejectsInsecureFiles(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(t *testing.T, s *Store)
	}{
		{"group readable file", func(t *testing.T, s *Store) { chmod(t, s.ConfigPath(), 0o640) }},
		{"world readable file", func(t *testing.T, s *Store) { chmod(t, s.ConfigPath(), 0o604) }},
		{"group writable dir", func(t *testing.T, s *Store) { chmod(t, s.ConfigDir, 0o770) }},
		{"wrong owner", func(_ *testing.T, s *Store) { s.OwnerUID++ }},
		{"symlinked file", func(t *testing.T, s *Store) {
			target := filepath.Join(t.TempDir(), "elsewhere.json")
			if err := os.WriteFile(target, []byte(`{}`), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(s.ConfigPath()); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, s.ConfigPath()); err != nil {
				t.Fatal(err)
			}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := testStore(t)
			if err := s.SaveConfig(&Config{Notifiers: map[string]Settings{"fake": {"url": hookURL}}}); err != nil {
				t.Fatal(err)
			}
			tt.mutate(t, s)
			_, err := s.LoadConfig()
			if err == nil {
				t.Fatal("expected the config to be rejected")
			}
			if strings.Contains(err.Error(), hookURL) {
				t.Fatal("error leaks the hookURL")
			}
		})
	}
}

func TestStoreRejectsCorruptConfigWithoutLeaking(t *testing.T) {
	s := testStore(t)
	if err := s.SaveConfig(&Config{}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(s.ConfigPath(), []byte(`{"notifiers": {"fake": {"url": "`+hookURL+`"}}, "x": `), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := s.LoadConfig()
	if err == nil || strings.Contains(err.Error(), hookURL) {
		t.Fatalf("err = %v", err)
	}
}

func chmod(t *testing.T, path string, mode fs.FileMode) {
	t.Helper()
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func TestDispatch(t *testing.T) {
	high := finding("ports/docker-ufw-bypass", "container web", report.SeverityHigh)
	high2 := finding("ports/docker-ufw-bypass", "container api", report.SeverityHigh)
	medium := finding("ports/host-listener", "host 0.0.0.0:22", report.SeverityMedium)

	type run struct {
		findings     []report.Finding
		complete     bool
		wantNew      int
		wantResolved int
		wantSent     bool
	}
	tests := []struct {
		name string
		runs []run
	}{
		{
			name: "first run reports, identical run stays quiet",
			runs: []run{
				{findings: []report.Finding{high, medium}, complete: true, wantNew: 1, wantSent: true},
				{findings: []report.Finding{high, medium}, complete: true},
			},
		},
		{
			name: "below threshold never notifies",
			runs: []run{{findings: []report.Finding{medium}, complete: true}},
		},
		{
			name: "new finding and resolved finding",
			runs: []run{
				{findings: []report.Finding{high}, complete: true, wantNew: 1, wantSent: true},
				{findings: []report.Finding{high, high2}, complete: true, wantNew: 1, wantSent: true},
				{findings: []report.Finding{high2}, complete: true, wantResolved: 1, wantSent: true},
				{findings: nil, complete: true, wantResolved: 1, wantSent: true},
				{findings: nil, complete: true},
			},
		},
		{
			name: "incomplete scan does not resolve",
			runs: []run{
				{findings: []report.Finding{high}, complete: true, wantNew: 1, wantSent: true},
				{findings: nil, complete: false},
				{findings: nil, complete: true, wantResolved: 1, wantSent: true},
			},
		},
		{
			name: "title changes do not re-notify",
			runs: []run{
				{findings: []report.Finding{high}, complete: true, wantNew: 1, wantSent: true},
				{findings: []report.Finding{{Module: high.Module, Rule: high.Rule, Resource: high.Resource, Severity: high.Severity, Title: "reworded"}}, complete: true},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := testStore(t)
			if err := s.SaveConfig(&Config{Notifiers: map[string]Settings{"fake": {"url": hookURL}}}); err != nil {
				t.Fatal(err)
			}
			for i, r := range tt.runs {
				var sent []Report
				outcomes, warnings := Dispatch(t.Context(), s, []Provider{fakeProvider{sent: &sent}}, nil, DispatchOptions{
					Findings: r.findings, Threshold: report.SeverityHigh, Complete: r.complete, Hostname: "vps1",
				})
				if len(warnings) != 0 {
					t.Fatalf("run %d: warnings %v", i, warnings)
				}
				if (len(sent) == 1) != r.wantSent {
					t.Fatalf("run %d: sent %d messages, wantSent %v", i, len(sent), r.wantSent)
				}
				want := Outcome{Notifier: "fake", Sent: r.wantSent, New: r.wantNew, Resolved: r.wantResolved}
				if len(outcomes) != 1 || outcomes[0] != want {
					t.Fatalf("run %d: outcomes %+v, want %+v", i, outcomes, want)
				}
				if r.wantSent && (len(sent[0].New) != r.wantNew || len(sent[0].Resolved) != r.wantResolved || sent[0].Hostname != "vps1") {
					t.Fatalf("run %d: report %+v", i, sent[0])
				}
			}
			fi, err := os.Stat(s.StatePath())
			if err == nil && fi.Mode().Perm() != 0o600 {
				t.Fatalf("state mode = %04o", fi.Mode().Perm())
			}
		})
	}
}

func TestDispatchWithoutConfigIsSilent(t *testing.T) {
	s := testStore(t)
	var sent []Report
	outcomes, warnings := Dispatch(t.Context(), s, []Provider{fakeProvider{sent: &sent}}, nil, DispatchOptions{
		Findings: []report.Finding{finding("r", "x", report.SeverityCritical)}, Threshold: report.SeverityHigh, Complete: true,
	})
	if len(warnings) != 0 || len(sent) != 0 || len(outcomes) != 0 {
		t.Fatalf("warnings=%v sent=%d outcomes=%v", warnings, len(sent), outcomes)
	}
	if _, err := os.Stat(s.StateDir); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("state directory must not be created without a config")
	}
}

func TestDispatchFailureRedactsAndRetries(t *testing.T) {
	s := testStore(t)
	if err := s.SaveConfig(&Config{Notifiers: map[string]Settings{"fake": {"url": hookURL}}}); err != nil {
		t.Fatal(err)
	}
	opts := DispatchOptions{Findings: []report.Finding{finding("r", "x", report.SeverityHigh)}, Threshold: report.SeverityHigh, Complete: true}

	var sent []Report
	outcomes, warnings := Dispatch(t.Context(), s, []Provider{fakeProvider{sent: &sent, sendErr: true}}, nil, opts)
	if len(warnings) != 0 || len(outcomes) != 1 || outcomes[0].Err == nil || outcomes[0].Sent {
		t.Fatalf("outcomes = %+v, warnings = %v", outcomes, warnings)
	}
	line := outcomes[0].String()
	if strings.Contains(line, hookURL) || !strings.Contains(line, "[redacted]") || !strings.HasPrefix(line, "fake: failed (") {
		t.Fatalf("failure not redacted: %q", line)
	}
	// The failed delivery is not remembered, so the next run retries.
	if Dispatch(t.Context(), s, []Provider{fakeProvider{sent: &sent}}, nil, opts); len(sent) != 1 {
		t.Fatalf("expected a retry, sent = %d", len(sent))
	}
}

func TestDispatchRefusesInsecureConfig(t *testing.T) {
	s := testStore(t)
	if err := s.SaveConfig(&Config{Notifiers: map[string]Settings{"fake": {"url": hookURL}}}); err != nil {
		t.Fatal(err)
	}
	chmod(t, s.ConfigPath(), 0o644)
	var sent []Report
	_, warnings := Dispatch(t.Context(), s, []Provider{fakeProvider{sent: &sent}}, nil, DispatchOptions{
		Findings: []report.Finding{finding("r", "x", report.SeverityHigh)}, Threshold: report.SeverityHigh, Complete: true,
	})
	if len(sent) != 0 || len(warnings) != 1 || !errors.Is(warnings[0], ErrInsecure) {
		t.Fatalf("sent=%d warnings=%v", len(sent), warnings)
	}
}

func TestConfigureAndRemove(t *testing.T) {
	s := testStore(t)
	var sent []Report

	err := Configure(t.Context(), s, fakeProvider{sent: &sent, sendErr: true}, Settings{"url": hookURL}, nil, "vps1")
	if err == nil || strings.Contains(err.Error(), hookURL) {
		t.Fatalf("err = %v", err)
	}
	if _, statErr := os.Stat(s.ConfigPath()); !errors.Is(statErr, fs.ErrNotExist) {
		t.Fatal("config must not be saved when the test message fails")
	}

	if err := Configure(t.Context(), s, fakeProvider{sent: &sent}, Settings{"url": "ftp://nope"}, nil, "vps1"); err == nil {
		t.Fatal("invalid settings must be rejected")
	}

	if err := Configure(t.Context(), s, fakeProvider{sent: &sent}, Settings{"url": hookURL}, nil, "vps1"); err != nil {
		t.Fatal(err)
	}
	if len(sent) != 1 || !sent[0].Test {
		t.Fatalf("expected one test message, got %+v", sent)
	}
	names, err := Configured(s, []Provider{fakeProvider{}})
	if err != nil || len(names) != 1 {
		t.Fatalf("configured = %v, %v", names, err)
	}

	removed, err := Remove(s, "fake")
	if err != nil || !removed {
		t.Fatalf("remove: %v %v", removed, err)
	}
	if removed, _ := Remove(s, "fake"); removed {
		t.Fatal("second remove should report nothing removed")
	}
}

type namedProvider struct {
	fakeProvider
	name string
}

func (p namedProvider) Name() string { return p.name }

func TestCheckProviders(t *testing.T) {
	tests := []struct {
		names   []string
		wantErr bool
	}{
		{[]string{"slack", "telegram"}, false},
		{[]string{"slack", "slack"}, true},
		{[]string{"status"}, true},
		{[]string{"Slack"}, true},
		{[]string{"a b"}, true},
	}
	for _, tt := range tests {
		var ps []Provider
		for _, n := range tt.names {
			ps = append(ps, namedProvider{name: n})
		}
		if err := CheckProviders(ps); (err != nil) != tt.wantErr {
			t.Errorf("CheckProviders(%v) = %v", tt.names, err)
		}
	}
}

func TestRedact(t *testing.T) {
	err := Redact(fmt.Errorf("post %s failed", hookURL), hookURL, "")
	if strings.Contains(err.Error(), hookURL) || err.Error() != "post [redacted] failed" {
		t.Fatalf("got %q", err)
	}
	if Redact(nil, hookURL) != nil {
		t.Fatal("nil must stay nil")
	}
}

func TestOutcomeString(t *testing.T) {
	tests := []struct {
		o    Outcome
		want string
	}{
		{Outcome{Notifier: "slack", Sent: true, New: 1}, "slack: sent (1 new, 0 resolved)"},
		{Outcome{Notifier: "slack", Sent: true, New: 2, Resolved: 3}, "slack: sent (2 new, 3 resolved)"},
		{Outcome{Notifier: "slack"}, "slack: nothing new"},
		{Outcome{Notifier: "slack", New: 1, Err: errors.New("slack: webhook returned HTTP 403")}, "slack: failed (webhook returned HTTP 403)"},
		{Outcome{Notifier: "slack", Err: errors.New("post\n\x1b[2Jx")}, "slack: failed (post [2Jx)"},
	}
	for _, tt := range tests {
		if got := tt.o.String(); got != tt.want {
			t.Errorf("got %q, want %q", got, tt.want)
		}
	}
}

// Accepted findings are not sent; accepting a notified finding does not
// report it as resolved, and an expired acceptance is reported as new.
func TestDispatchSkipsAcceptedFindings(t *testing.T) {
	s := testStore(t)
	if err := s.SaveConfig(&Config{Notifiers: map[string]Settings{"fake": {"url": hookURL}}}); err != nil {
		t.Fatal(err)
	}
	var sent []Report
	dispatch := func(findings ...report.Finding) {
		t.Helper()
		if _, w := Dispatch(t.Context(), s, []Provider{fakeProvider{sent: &sent}}, nil, DispatchOptions{
			Findings: findings, Threshold: report.SeverityHigh, Complete: true, Hostname: "vps1"}); len(w) > 0 {
			t.Fatal(w)
		}
	}
	open := finding("ports/docker-ufw-bypass", "container db", report.SeverityHigh)
	accepted := open
	accepted.Accepted = &report.Acceptance{Reason: "VPN only", Expires: "2027-06-01"}

	dispatch(accepted)
	if len(sent) != 0 {
		t.Fatalf("accepted finding was sent: %+v", sent)
	}
	dispatch(open) // acceptance expired
	if len(sent) != 1 || len(sent[0].New) != 1 {
		t.Fatalf("expired acceptance must be notified as new: %+v", sent)
	}
	dispatch(accepted) // accepted again
	if len(sent) != 1 {
		t.Fatalf("accepting a finding must not send a resolved message: %+v", sent)
	}
	dispatch(open)
	if len(sent) != 2 || len(sent[1].New) != 1 {
		t.Fatalf("expiring again must notify again: %+v", sent)
	}
}
