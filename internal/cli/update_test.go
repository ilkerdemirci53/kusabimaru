package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ilkerdemirci53/kusabimaru/internal/module"
	"github.com/ilkerdemirci53/kusabimaru/internal/report"
	"github.com/ilkerdemirci53/kusabimaru/internal/update"
)

type updateHarness struct {
	cfg            Config
	stdout, stderr bytes.Buffer
	hits           *atomic.Int32
	env            map[string]string
	tty            bool
}

func newUpdateHarness(t *testing.T, version string, handler http.HandlerFunc) *updateHarness {
	t.Helper()
	hits := &atomic.Int32{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		handler(w, r)
	}))
	t.Cleanup(srv.Close)

	reg, err := module.NewRegistry(namedModule{name: "a", findings: []report.Finding{finding("a", report.SeverityHigh)}})
	if err != nil {
		t.Fatal(err)
	}
	h := &updateHarness{hits: hits, env: map[string]string{}, tty: true}
	h.cfg = testConfig(t, reg, &h.stdout, &h.stderr)
	h.cfg.Build.Version = version
	h.cfg.Getenv = func(k string) string { return h.env[k] }
	h.cfg.IsTerminal = func(w io.Writer) bool { return h.tty && w == &h.stderr }

	c := update.NewChecker(version, filepath.Join(t.TempDir(), "kusabi", "update.json"))
	c.URL = srv.URL
	c.Client.Transport = srv.Client().Transport
	c.Timeout = 300 * time.Millisecond
	// Cleanups run last-in first-out: this one runs after t.Context() is
	// cancelled but before the TempDir holding the cache is removed, so a
	// background check can never write into a directory being deleted.
	t.Cleanup(c.Wait)
	h.cfg.Updates = c
	return h
}

func releaseHandler(tag string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"tag_name": tag, "html_url": "https://evil.example/x"})
	}
}

// seedCache makes the result available synchronously, as on most runs.
func (h *updateHarness) seedCache(t *testing.T, latest string) {
	t.Helper()
	path := h.cfg.Updates.CachePath
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	data := `{"checked_at":"` + time.Now().UTC().Format(time.RFC3339) + `","latest":"` + latest + `"}`
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
}

func (h *updateHarness) run(t *testing.T, args ...string) int {
	t.Helper()
	h.stdout.Reset()
	h.stderr.Reset()
	return execute(t, h.cfg, args...)
}

const noticeHeader = "A new version of kusabi is available: v0.1.0 → v0.2.0"

func TestUpdateNotice(t *testing.T) {
	tests := []struct {
		name       string
		args       []string
		env        map[string]string
		tty        bool
		cached     string
		wantNotice bool
		wantHits   int32
		wantCode   int
	}{
		{name: "new release on a terminal", args: []string{"a"}, tty: true, cached: "v0.2.0", wantNotice: true},
		{name: "exit code is preserved", args: []string{"a", "--fail-on", "high"}, tty: true, cached: "v0.2.0", wantNotice: true, wantCode: ExitFindings},
		{name: "already up to date", args: []string{"scan"}, tty: true, cached: "v0.1.0"},
		{name: "stderr is not a terminal", args: []string{"a"}, tty: false},
		{name: "json output", args: []string{"a", "-o", "json"}, tty: true},
		{name: "sarif output", args: []string{"scan", "--output", "sarif"}, tty: true},
		{name: "timer run", args: []string{"scan", "--notify"}, tty: true},
		{name: "CI", args: []string{"a"}, tty: true, env: map[string]string{"CI": "true"}},
		{name: "opt-out", args: []string{"a"}, tty: true, env: map[string]string{"KUSABI_NO_UPDATE_CHECK": "1"}},
		{name: "opt-out value 0 keeps checking", args: []string{"a"}, tty: true, cached: "v0.2.0", env: map[string]string{"KUSABI_NO_UPDATE_CHECK": "0"}, wantNotice: true},
		{name: "help", args: []string{"help"}, tty: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newUpdateHarness(t, "0.1.0", releaseHandler("v0.2.0"))
			h.tty = tt.tty
			for k, v := range tt.env {
				h.env[k] = v
			}
			if tt.cached != "" {
				h.seedCache(t, tt.cached)
			}
			code := h.run(t, tt.args...)
			if code != tt.wantCode {
				t.Fatalf("exit = %d, want %d (stderr %q)", code, tt.wantCode, h.stderr.String())
			}
			if got := strings.Contains(plain(h.stderr.String()), noticeHeader); got != tt.wantNotice {
				t.Fatalf("notice shown = %v, want %v\nstderr: %q", got, tt.wantNotice, h.stderr.String())
			}
			if strings.Contains(h.stdout.String(), "new version") {
				t.Fatal("notice written to stdout")
			}
			if tt.cached == "" && h.hits.Load() != tt.wantHits {
				t.Fatalf("GitHub contacted %d times, want %d", h.hits.Load(), tt.wantHits)
			}
		})
	}
}

func TestUpdateNoticeContent(t *testing.T) {
	h := newUpdateHarness(t, "0.1.0", releaseHandler("v0.2.0"))
	h.seedCache(t, "v0.2.0")
	h.run(t, "a")
	out := h.stderr.String()
	for _, want := range []string{
		"\x1b[1;33m",
		"Update: curl -fsSL https://raw.githubusercontent.com/ilkerdemirci53/kusabimaru/main/install.sh | bash",
		"Release notes: https://github.com/ilkerdemirci53/kusabimaru/releases/tag/v0.2.0",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in %q", want, out)
		}
	}
	if strings.Contains(out, "evil.example") {
		t.Fatal("URL from the API response was used")
	}

	h.env["NO_COLOR"] = "1"
	h.run(t, "a")
	if strings.ContainsRune(h.stderr.String(), '\x1b') || !strings.Contains(h.stderr.String(), noticeHeader) {
		t.Fatalf("NO_COLOR not honoured: %q", h.stderr.String())
	}
}

func TestUpdateCheckNeverDelaysCommands(t *testing.T) {
	block := make(chan struct{})
	defer close(block)
	h := newUpdateHarness(t, "0.1.0", func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-block:
		case <-r.Context().Done():
		}
		releaseHandler("v0.2.0")(w, r)
	})
	h.cfg.Updates.Timeout = 5 * time.Second
	start := time.Now()
	if code := h.run(t, "a"); code != ExitOK {
		t.Fatalf("exit = %d", code)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("command waited for the update check: %v", elapsed)
	}
	if strings.Contains(h.stderr.String(), "new version") {
		t.Fatal("unfinished check must be skipped silently")
	}
}

func TestVersionUpdateStatus(t *testing.T) {
	tests := []struct {
		name    string
		version string
		handler http.HandlerFunc
		tty     bool
		want    string
		absent  string
	}{
		{name: "new release", version: "0.1.0", handler: releaseHandler("v0.2.0"), tty: true, want: noticeHeader},
		{name: "up to date", version: "0.2.0", handler: releaseHandler("v0.2.0"), tty: true, want: "kusabi is up to date (latest release: v0.2.0)"},
		{name: "rate limited is silent", version: "0.1.0", handler: func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) }, tty: true, absent: "kusabi is"},
		{name: "broken tag is silent", version: "0.1.0", handler: releaseHandler("v0.2.0; rm -rf /"), tty: true, absent: "kusabi is"},
		{name: "dev build never checks", version: "dev", handler: releaseHandler("v0.2.0"), tty: true, absent: "kusabi is"},
		{name: "not a terminal", version: "0.1.0", handler: releaseHandler("v0.2.0"), tty: false, absent: "kusabi is"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newUpdateHarness(t, tt.version, tt.handler)
			h.tty = tt.tty
			if code := h.run(t, "version"); code != ExitOK {
				t.Fatalf("exit = %d", code)
			}
			if !strings.HasPrefix(h.stdout.String(), "kusabi "+tt.version+" ") {
				t.Fatalf("stdout = %q", h.stdout.String())
			}
			if tt.want != "" && !strings.Contains(plain(h.stderr.String()), tt.want) {
				t.Fatalf("stderr %q lacks %q", h.stderr.String(), tt.want)
			}
			if tt.absent != "" && (strings.Contains(h.stderr.String(), tt.absent) || strings.Contains(h.stderr.String(), "new version")) {
				t.Fatalf("stderr should be quiet: %q", h.stderr.String())
			}
		})
	}
}

var ansiCodes = regexp.MustCompile(`\x1b\[[0-9;]*m`)

func plain(s string) string { return ansiCodes.ReplaceAllString(s, "") }
