package update

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type fakeGitHub struct {
	srv  *httptest.Server
	hits atomic.Int32
}

func newFakeGitHub(t *testing.T, handler http.HandlerFunc) *fakeGitHub {
	t.Helper()
	f := &fakeGitHub{}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.hits.Add(1)
		if r.Method != http.MethodGet || r.Header.Get("Authorization") != "" {
			t.Errorf("unexpected request: %s auth=%q", r.Method, r.Header.Get("Authorization"))
		}
		handler(w, r)
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func tagHandler(tag string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"tag_name": tag,
			"html_url": "https://evil.example/phish",
			"body":     "notes",
		})
	}
}

type clock struct{ now time.Time }

func (c *clock) Now() time.Time { return c.now }

func newTestChecker(t *testing.T, gh *fakeGitHub, current string) (*Checker, *clock) {
	t.Helper()
	clk := &clock{now: time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)}
	c := NewChecker(current, filepath.Join(t.TempDir(), "kusabi", "update.json"))
	c.URL = gh.srv.URL + "/repos/ilkerdemirci53/kusabimaru/releases/latest"
	c.Client.Transport = gh.srv.Client().Transport
	c.Timeout = 200 * time.Millisecond
	c.Now = clk.Now
	return c, clk
}

func TestCheck(t *testing.T) {
	tests := []struct {
		name       string
		handler    http.HandlerFunc
		wantErr    bool
		wantLatest string
		wantNewer  bool
	}{
		{name: "newer release", handler: tagHandler("v0.2.0"), wantLatest: "v0.2.0", wantNewer: true},
		{name: "major bump compares numerically", handler: tagHandler("v0.10.0"), wantLatest: "v0.10.0", wantNewer: true},
		{name: "up to date", handler: tagHandler("v0.1.0"), wantLatest: "v0.1.0"},
		{name: "older release", handler: tagHandler("v0.0.9"), wantLatest: "v0.0.9"},
		{name: "pre-release tag", handler: tagHandler("v0.2.0-rc1"), wantErr: true},
		{name: "tag without v", handler: tagHandler("0.2.0"), wantErr: true},
		{name: "short tag", handler: tagHandler("v0.2"), wantErr: true},
		{name: "escape sequence in tag", handler: tagHandler("v9.9.9\x1b[31m"), wantErr: true},
		{name: "huge number", handler: tagHandler("v99999999999.0.0"), wantErr: true},
		{name: "missing tag", handler: func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, `{}`) }, wantErr: true},
		{name: "malformed json", handler: func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, `{"tag_name":`) }, wantErr: true},
		{
			name: "oversized response",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				_, _ = fmt.Fprintf(w, `{"tag_name":"v0.2.0","body":"%s"}`, strings.Repeat("x", maxBodyBytes))
			},
			wantErr: true,
		},
		{
			name: "rate limited",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("X-RateLimit-Remaining", "0")
				http.Error(w, `{"message":"API rate limit exceeded"}`, http.StatusForbidden)
			},
			wantErr: true,
		},
		{name: "server error", handler: func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadGateway) }, wantErr: true},
		{
			name: "redirect is not followed",
			handler: func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/moved" {
					tagHandler("v0.2.0")(w, r)
					return
				}
				http.Redirect(w, r, "/moved", http.StatusMovedPermanently)
			},
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gh := newFakeGitHub(t, tt.handler)
			c, _ := newTestChecker(t, gh, "0.1.0")
			r, err := c.Check(t.Context())
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
			if err == nil && (r.Latest != tt.wantLatest || r.Newer != tt.wantNewer || r.Current != "v0.1.0") {
				t.Fatalf("result = %+v", r)
			}
			fi, err := os.Stat(c.CachePath)
			if err != nil {
				t.Fatalf("every attempt must be cached: %v", err)
			}
			if fi.Mode().Perm() != 0o600 {
				t.Fatalf("cache mode = %04o", fi.Mode().Perm())
			}
		})
	}
}

func TestCheckTimeout(t *testing.T) {
	release := make(chan struct{})
	gh := newFakeGitHub(t, func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
		tagHandler("v0.2.0")(w, r)
	})
	defer close(release)
	c, _ := newTestChecker(t, gh, "0.1.0")
	start := time.Now()
	if _, err := c.Check(t.Context()); err == nil {
		t.Fatal("expected a timeout")
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("timeout not enforced: %v", elapsed)
	}
}

func TestCacheLimitsChecksToOncePerInterval(t *testing.T) {
	tests := []struct {
		name     string
		handler  http.HandlerFunc
		advance  time.Duration
		wantHits int32
	}{
		{name: "fresh success is reused", handler: tagHandler("v0.2.0"), advance: 23 * time.Hour, wantHits: 1},
		{name: "fresh failure is not retried", handler: func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) }, advance: time.Hour, wantHits: 1},
		{name: "stale entry is refreshed", handler: tagHandler("v0.2.0"), advance: 25 * time.Hour, wantHits: 2},
		{name: "clock going backwards refreshes", handler: tagHandler("v0.2.0"), advance: -time.Hour, wantHits: 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gh := newFakeGitHub(t, tt.handler)
			c, clk := newTestChecker(t, gh, "v0.1.0")
			_, _ = c.Check(t.Context())
			clk.now = clk.now.Add(tt.advance)
			_, _ = c.Check(t.Context())
			if got := gh.hits.Load(); got != tt.wantHits {
				t.Fatalf("hits = %d, want %d", got, tt.wantHits)
			}
		})
	}
}

func TestCorruptCacheIsIgnored(t *testing.T) {
	for _, content := range []string{"not json", `{"checked_at":"2026-12-03T11:00:00Z","latest":"v1.0.0\u001b[2J"}`, `{"x":1}`} {
		gh := newFakeGitHub(t, tagHandler("v0.2.0"))
		c, _ := newTestChecker(t, gh, "0.1.0")
		if err := os.MkdirAll(filepath.Dir(c.CachePath), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(c.CachePath, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		r, err := c.Check(t.Context())
		if strings.Contains(content, "latest") {
			// Fresh entry with an invalid tag: never shown, not re-fetched.
			if err == nil || gh.hits.Load() != 0 {
				t.Fatalf("%q: r=%+v err=%v hits=%d", content, r, err, gh.hits.Load())
			}
			continue
		}
		if err != nil || r.Latest != "v0.2.0" || gh.hits.Load() != 1 {
			t.Fatalf("%q: r=%+v err=%v hits=%d", content, r, err, gh.hits.Load())
		}
	}
}

func TestDevBuildsNeverCheck(t *testing.T) {
	for _, v := range []string{"dev", "", "baa1dbb-dirty", "v0.1.0-3-gbaa1dbb", "0.1.0-rc1", "1.2"} {
		gh := newFakeGitHub(t, tagHandler("v9.0.0"))
		c, _ := newTestChecker(t, gh, v)
		if c.Enabled() {
			t.Errorf("%q: enabled", v)
		}
		if _, err := c.Check(t.Context()); err == nil {
			t.Errorf("%q: check succeeded", v)
		}
		if _, ok := <-c.Start(t.Context()); ok {
			t.Errorf("%q: Start produced a result", v)
		}
		if gh.hits.Load() != 0 {
			t.Errorf("%q: contacted GitHub", v)
		}
	}
}

func TestStart(t *testing.T) {
	gh := newFakeGitHub(t, tagHandler("v0.2.0"))
	c, _ := newTestChecker(t, gh, "0.1.0")

	r, ok := <-c.Start(t.Context())
	if !ok || !r.Newer || gh.hits.Load() != 1 {
		t.Fatalf("background check: %+v %v hits=%d", r, ok, gh.hits.Load())
	}
	// Second start is answered from the cache synchronously.
	ch := c.Start(t.Context())
	select {
	case r, ok := <-ch:
		if !ok || r.Latest != "v0.2.0" {
			t.Fatalf("cached result: %+v %v", r, ok)
		}
	default:
		t.Fatal("cached result must be available immediately")
	}
	if gh.hits.Load() != 1 {
		t.Fatal("cache not used")
	}
}

// Wait returns only after an interrupted background check has recorded its
// attempt, so callers can safely remove the cache directory afterwards.
func TestWaitCoversTheCacheWrite(t *testing.T) {
	gh := newFakeGitHub(t, func(_ http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	})
	c, _ := newTestChecker(t, gh, "0.1.0")
	ctx, cancel := context.WithCancel(t.Context())
	ch := c.Start(ctx)
	cancel()
	c.Wait()
	if _, err := os.Stat(c.CachePath); err != nil {
		t.Fatalf("cache not written before Wait returned: %v", err)
	}
	if _, ok := <-ch; ok {
		t.Fatal("a cancelled check must not produce a result")
	}
}

func TestReleaseNotesURLIsFixed(t *testing.T) {
	if got := ReleaseNotesURL("v0.2.0"); got != "https://github.com/ilkerdemirci53/kusabimaru/releases/tag/v0.2.0" {
		t.Fatal(got)
	}
}
